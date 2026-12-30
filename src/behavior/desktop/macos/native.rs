use super::{Action, Control, Frame, Role, Target, role, unique, virtual_key};
use accessibility_sys::*;
use anyhow::{Context, Result, ensure};
use core_foundation::{
    array::CFArray,
    base::{CFType, TCFType},
    boolean::CFBoolean,
    string::CFString,
};
use core_graphics::{
    event::{CGEvent, CGEventFlags, KeyCode},
    event_source::{CGEventSource, CGEventSourceStateID},
};
use std::{
    collections::VecDeque,
    process::Child,
    thread,
    time::{Duration, Instant},
};

pub fn trusted() -> bool {
    unsafe { AXIsProcessTrusted() }
}

pub fn require_access() -> Result<()> {
    ensure!(
        trusted(),
        "macOS Accessibility permission is required for the runner. Review Privacy & Security > Accessibility for the launching terminal or app, relaunch it and check doctor"
    );
    Ok(())
}

#[derive(Debug)]
struct AxError(AXError);
impl std::fmt::Display for AxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", error_string(self.0), self.0)
    }
}
impl std::error::Error for AxError {}
fn checked(code: AXError) -> Result<()> {
    if code == kAXErrorSuccess {
        Ok(())
    } else {
        Err(AxError(code).into())
    }
}
fn retryable(err: &anyhow::Error) -> bool {
    err.downcast_ref::<AxError>().is_some_and(|e| {
        e.0 == kAXErrorCannotComplete || e.0 == kAXErrorInvalidUIElement || e.0 == kAXErrorFailure
    })
}

struct Element(CFType);

impl Element {
    fn application(pid: i32) -> Result<Self> {
        let raw = unsafe { AXUIElementCreateApplication(pid) };
        ensure!(!raw.is_null(), "cannot create app accessibility object");
        Self::new(unsafe { CFType::wrap_under_create_rule(raw.cast()) })
    }
    fn new(value: CFType) -> Result<Self> {
        ensure!(
            value.type_of() == unsafe { AXUIElementGetTypeID() },
            "expected an AX element"
        );
        let el = Self(value);
        checked(unsafe { AXUIElementSetMessagingTimeout(el.raw(), 0.5) })
            .context("setting AX timeout")?;
        Ok(el)
    }
    fn raw(&self) -> AXUIElementRef {
        self.0.as_CFTypeRef().cast_mut().cast()
    }
    fn owned(&self, pid: i32) -> Result<()> {
        let mut owner = 0;
        checked(unsafe { AXUIElementGetPid(self.raw(), &mut owner) })?;
        ensure!(owner == pid, "AX control belongs to a different process");
        Ok(())
    }
    fn get(&self, key: &str) -> Result<Option<CFType>> {
        let mut out = std::ptr::null();
        let code = unsafe {
            AXUIElementCopyAttributeValue(
                self.raw(),
                CFString::new(key).as_concrete_TypeRef(),
                &mut out,
            )
        };
        if code == kAXErrorAttributeUnsupported || code == kAXErrorNoValue {
            return Ok(None);
        }
        checked(code).with_context(|| format!("reading {key}"))?;
        ensure!(!out.is_null(), "null accessibility attribute {key}");
        Ok(Some(unsafe { CFType::wrap_under_create_rule(out) }))
    }
    fn string(&self, key: &str) -> Result<Option<String>> {
        self.get(key)?
            .map(|v| {
                let text = v
                    .downcast_into::<CFString>()
                    .with_context(|| format!("{key} is not text"))?;
                ensure!(text.char_len() <= 65536, "oversized AX string");
                Ok(text.to_string())
            })
            .transpose()
    }
    fn flag(&self, key: &str) -> Result<Option<bool>> {
        self.get(key)?
            .map(|v| {
                v.downcast_into::<CFBoolean>()
                    .map(bool::from)
                    .with_context(|| format!("{key} is not boolean"))
            })
            .transpose()
    }
    fn children(&self, key: &str, queue: &mut VecDeque<Self>, limit: usize) -> Result<()> {
        let Some(value) = self.get(key)? else {
            return Ok(());
        };
        let nodes = value
            .downcast_into::<CFArray>()
            .context("expected AX element list")?;
        ensure!(
            nodes.len() as usize <= limit.saturating_sub(queue.len()),
            "accessibility tree exceeds 4096 elements"
        );
        for item in nodes.iter() {
            ensure!(!item.is_null(), "null AX element");
            queue.push_back(Self::new(unsafe { CFType::wrap_under_get_rule(*item) })?);
        }
        Ok(())
    }
    fn writable(&self, key: &str) -> Result<bool> {
        let mut allowed = 0;
        let code = unsafe {
            AXUIElementIsAttributeSettable(
                self.raw(),
                CFString::new(key).as_concrete_TypeRef(),
                &mut allowed,
            )
        };
        if code == kAXErrorAttributeUnsupported {
            return Ok(false);
        }
        checked(code).with_context(|| format!("checking writability of {key}"))?;
        Ok(allowed != 0)
    }
    fn secure(&self) -> Result<bool> {
        Ok(
            self.string(kAXSubroleAttribute)?.as_deref() == Some(kAXSecureTextFieldSubrole)
                || self.string(kAXRoleAttribute)?.as_deref() == Some(kAXSecureTextFieldSubrole)
                || self.flag("AXProtectedContent")?.unwrap_or(false),
        )
    }
    fn focus(&self) -> Result<()> {
        checked(unsafe {
            AXUIElementSetAttributeValue(
                self.raw(),
                CFString::new(kAXFocusedAttribute).as_concrete_TypeRef(),
                CFBoolean::true_value().as_CFTypeRef(),
            )
        })
        .context("setting AX focus")
    }
    fn press(&self) -> Result<()> {
        checked(unsafe {
            AXUIElementPerformAction(
                self.raw(),
                CFString::new(kAXPressAction).as_concrete_TypeRef(),
            )
        })
        .context("performing AXPress")
    }
    fn control(&self, expected: Role) -> Result<Option<Control>> {
        let Some(actual) = self.string(kAXRoleAttribute)?.as_deref().and_then(role) else {
            return Ok(None);
        };
        if expected != actual {
            return Ok(None);
        }
        let secure = self.secure()?;
        let mut title = self.string(kAXTitleAttribute)?;
        let description = self.string(kAXDescriptionAttribute)?;
        if actual == Role::Text
            && !secure
            && title.as_deref().is_none_or(str::is_empty)
            && description.is_none()
        {
            title = self.string(kAXValueAttribute)?;
        }
        Ok(Some(Control {
            role: actual,
            title,
            description,
            id: self.string(kAXIdentifierAttribute)?,
            secure,
            enabled: self.flag(kAXEnabledAttribute)?.unwrap_or(true),
        }))
    }
}

struct Driver<'a> {
    app: Element,
    pid: i32,
    child: &'a mut Child,
    sample: &'a mut dyn FnMut(&Child),
    end: Instant,
}
impl Driver<'_> {
    fn live(&mut self) -> Result<()> {
        ensure!(Instant::now() < self.end, "desktop step timed out");
        ensure!(
            self.child.try_wait()?.is_none(),
            "desktop process exited before workflow completed"
        );
        (self.sample)(self.child);
        Ok(())
    }
    fn find(&mut self, target: &Target) -> Result<Option<Element>> {
        let mut queue = VecDeque::new();
        self.app.children(kAXWindowsAttribute, &mut queue, 4096)?;
        let mut found = None;
        let mut left = 4096;
        while let Some(e) = queue.pop_front() {
            self.live()?;
            left -= 1;
            e.owned(self.pid)?;
            if e.flag(kAXHiddenAttribute)?.unwrap_or(false)
                || e.flag(kAXMinimizedAttribute)?.unwrap_or(false)
            {
                continue;
            }
            if let Some(name) = &target.window
                && e.string(kAXRoleAttribute)?.as_deref() == Some("AXWindow")
                && e.string(kAXTitleAttribute)?.as_ref() != Some(name)
            {
                continue;
            }
            if target.role != Role::Window {
                e.children(kAXChildrenAttribute, &mut queue, left)?;
            }
            if let Some(c) = e.control(target.role)?
                && c.matches(target)
            {
                unique(&mut found, e)?
            }
        }
        Ok(found)
    }
    fn resolve(&mut self, t: &Target) -> Result<Element> {
        loop {
            self.live()?;
            match self.find(t) {
                Ok(Some(e)) => return Ok(e),
                Ok(None) => {}
                Err(e) if retryable(&e) => {}
                Err(e) => return Err(e),
            }
            ensure!(
                self.end.saturating_duration_since(Instant::now()) > Duration::from_millis(40),
                "desktop selector timed out: {t:?}"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }
    fn focused(&self, e: &Element, t: &Target) -> Result<bool> {
        if !self.app.flag(kAXFrontmostAttribute)?.unwrap_or(false) {
            return Ok(false);
        }
        let attribute = if t.role == Role::Window {
            kAXFocusedWindowAttribute
        } else {
            kAXFocusedUIElementAttribute
        };
        Ok(self.app.get(attribute)?.is_some_and(|v| v == e.0))
    }
    fn focus(&mut self, e: &Element, t: &Target) -> Result<()> {
        let mut requested = false;
        let until = Instant::now() + Duration::from_secs(1);
        while !self.focused(e, t)? {
            self.live()?;
            ensure!(
                Instant::now() < until,
                "keyboard target lacks focus in the frontmost child application"
            );
            if !requested && t.role != Role::Window && e.writable(kAXFocusedAttribute)? {
                e.focus()?;
                requested = true
            }
            thread::sleep(Duration::from_millis(15));
        }
        Ok(())
    }
    fn keyboard(&mut self, e: &Element, t: &Target, code: u16, text: Option<&str>) -> Result<()> {
        let source = CGEventSource::new(CGEventSourceStateID::Private)
            .map_err(|_| anyhow::anyhow!("cannot create private keyboard source"))?;
        let event = |down| {
            let event = CGEvent::new_keyboard_event(source.clone(), code, down)
                .map_err(|_| anyhow::anyhow!("cannot create keyboard event"))?;
            event.set_flags(CGEventFlags::empty());
            if let Some(text) = text {
                event.set_string(text)
            }
            Ok::<_, anyhow::Error>(event)
        };
        let down = event(true)?;
        let up = event(false)?;
        self.live()?;
        e.owned(self.pid)?;
        ensure!(
            !e.secure()? && self.focused(e, t)?,
            "keyboard target changed or is protected"
        );
        self.live()?;
        down.post_to_pid(self.pid);
        up.post_to_pid(self.pid);
        Ok(())
    }
    fn perform(&mut self, index: usize, a: &Action) -> Result<Frame> {
        let t = a.target();
        let e = self.resolve(t)?;
        let control = e.control(t.role)?.context("AX target disappeared")?;
        let mut frame = control.frame(index, a)?;
        if a.captures_value() || matches!(a, Action::Type { .. }) {
            let read_only =
                !(e.writable(kAXValueAttribute)? || e.writable(kAXSelectedTextAttribute)?);
            if let Action::Observe { expect_value, .. } = a {
                let until = Instant::now() + Duration::from_millis(500);
                let value = loop {
                    self.live()?;
                    ensure!(!e.secure()?, "refusing password control");
                    let value = e
                        .string(kAXValueAttribute)?
                        .context("edit control has no text value")?;
                    ensure!(value.len() <= 65536, "edit value exceeds 64 KiB");
                    if expect_value.as_ref().is_none_or(|v| v == &value) || Instant::now() >= until
                    {
                        break value;
                    }
                    thread::sleep(Duration::from_millis(15))
                };
                frame.value = Some(value);
                frame.read_only = Some(read_only);
            } else {
                ensure!(!read_only, "edit control is read-only")
            }
        }
        self.live()?;
        e.owned(self.pid)?;
        match a {
            Action::Observe {
                visual: Some(region),
                ..
            } => {
                thread::sleep(Duration::from_millis(100));
                frame.rgb = Some(capture(self.pid, &frame.name, region)?);
            }
            Action::Wait { ms, .. } => thread::sleep(Duration::from_millis((*ms).into())),
            Action::Catalog { .. }
            | Action::Resize { .. }
            | Action::Chord { .. }
            | Action::Pointer { .. } => {
                anyhow::bail!("extended input unavailable on macOS")
            }
            Action::Observe { .. } => {}
            Action::Key { key, .. } => {
                self.focus(&e, t)?;
                self.keyboard(&e, t, virtual_key(key).context("unmapped macOS key")?, None)?;
                thread::sleep(Duration::from_millis(30));
            }
            Action::Type { text, .. } => {
                self.focus(&e, t)?;
                for ch in text.chars() {
                    self.keyboard(&e, t, KeyCode::ANSI_A, Some(ch.encode_utf8(&mut [0; 4])))?;
                }
            }
            Action::Invoke { .. } => e.press()?,
            Action::Close { .. } => {
                let close = Element::new(
                    e.get(kAXCloseButtonAttribute)?
                        .context("window has no close button")?,
                )?;
                close.owned(self.pid)?;
                ensure!(
                    close.flag(kAXEnabledAttribute)?.unwrap_or(true),
                    "window close button disabled"
                );
                self.live()?;
                close.press()?;
            }
        }
        Ok(frame)
    }
}

pub fn drive(
    child: &mut Child,
    actions: &[Action],
    end: Instant,
    sample: &mut impl FnMut(&Child),
) -> Result<Vec<Frame>> {
    require_access()?;
    let pid = i32::try_from(child.id())?;
    let app = Element::application(pid)?;
    let mut driver = Driver {
        app,
        pid,
        child,
        sample,
        end,
    };
    let mut frames = Vec::with_capacity(actions.len());
    for (i, action) in actions.iter().enumerate() {
        frames.push(
            driver
                .perform(i + 1, action)
                .with_context(|| format!("desktop action {} on {:?}", i + 1, action.target()))?,
        );
    }
    Ok(frames)
}

fn capture(pid: i32, name: &str, region: &super::super::visual::Region) -> Result<String> {
    use core_foundation::{dictionary::CFDictionary, number::CFNumber};
    use core_graphics::{
        access::ScreenCaptureAccess, base::*, color_space::CGColorSpace, context::CGContext,
        display::CGRectNull, geometry::*, window::*,
    };
    ensure!(
        ScreenCaptureAccess.preflight(),
        "macOS Screen Recording permission is required for visual checks"
    );
    let windows =
        copy_window_info(kCGWindowListOptionOnScreenOnly, 0).context("cannot list windows")?;
    let mut matched = None;
    for item in windows.iter() {
        let Some(info) =
            (unsafe { CFType::wrap_under_get_rule(*item) }).downcast_into::<CFDictionary>()
        else {
            continue;
        };
        let value = |key: &str| {
            info.find(CFString::new(key).as_CFTypeRef())
                .map(|v| unsafe { CFType::wrap_under_get_rule(*v) })
        };
        let number = |key: &str| value(key)?.downcast_into::<CFNumber>()?.to_i32();
        if number("kCGWindowOwnerPID") == Some(pid)
            && value("kCGWindowName")
                .and_then(|v| v.downcast_into::<CFString>())
                .is_some_and(|v| v == name)
        {
            unique(
                &mut matched,
                number("kCGWindowNumber").context("missing window id")? as u32,
            )?;
        }
    }
    let id = matched.context("no matching visible window for visual check")?;
    let image = create_image(
        unsafe { CGRectNull },
        kCGWindowListOptionIncludingWindow,
        id,
        kCGWindowImageBoundsIgnoreFraming | kCGWindowImageNominalResolution,
    )
    .context("window capture unavailable")?;
    let (w, h) = (image.width(), image.height());
    ensure!(
        w > 0 && h > 0 && w.saturating_mul(h) <= 33554432,
        "invalid window size"
    );
    let mut context = CGContext::create_bitmap_context(
        None,
        w,
        h,
        8,
        w * 4,
        &CGColorSpace::create_device_rgb(),
        kCGImageAlphaPremultipliedFirst | kCGBitmapByteOrder32Little,
    );
    context.draw_image(
        CGRect::new(&CGPoint::new(0., 0.), &CGSize::new(w as f64, h as f64)),
        &image,
    );
    region.crop_bgra(context.data(), w * 4, w, h)
}
