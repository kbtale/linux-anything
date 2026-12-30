use super::{Action, Frame, Role, Target, keycode};
use ::windows::{
    Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        System::Com::*,
        UI::{Accessibility::*, WindowsAndMessaging::*},
    },
    core::BOOL,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    os::windows::io::{AsHandle, AsRawHandle, OwnedHandle},
    process::Child,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

mod input;
struct Apartment;
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() }
    }
}
struct Windows {
    pid: u32,
    handles: Vec<HWND>,
}
fn owned(hwnd: HWND, pid: u32) -> bool {
    let mut actual = 0;
    unsafe {
        GetWindowThreadProcessId(hwnd, Some(&mut actual)) != 0
            && actual == pid
            && IsWindowVisible(hwnd).as_bool()
    }
}
unsafe extern "system" fn collect(hwnd: HWND, param: LPARAM) -> BOOL {
    let windows = unsafe { &mut *(param.0 as *mut Windows) };
    if owned(hwnd, windows.pid) {
        windows.handles.push(hwnd)
    }
    BOOL(1)
}
fn role_id(role: Role) -> UIA_CONTROLTYPE_ID {
    match role {
        Role::Window => UIA_WindowControlTypeId,
        Role::Button => UIA_ButtonControlTypeId,
        Role::Text => UIA_TextControlTypeId,
        Role::Edit => UIA_EditControlTypeId,
    }
}
struct Driver {
    api: IUIAutomation,
    process: OwnedHandle,
    pid: u32,
    end: Instant,
}
impl Driver {
    fn remaining(&self) -> Result<Duration> {
        let state = unsafe {
            windows_sys::Win32::System::Threading::WaitForSingleObject(
                self.process.as_raw_handle(),
                0,
            )
        };
        ensure!(
            state == windows_sys::Win32::Foundation::WAIT_TIMEOUT,
            "desktop child no longer running"
        );
        self.end
            .checked_duration_since(Instant::now())
            .context("desktop step timed out")
    }
    fn matches(&self, e: &IUIAutomationElement, t: &Target) -> Result<bool> {
        unsafe {
            if e.CurrentProcessId()? as u32 != self.pid
                || e.CurrentControlType()? != role_id(t.role)
                || e.CurrentIsOffscreen()?.as_bool()
            {
                return Ok(false);
            }
            if let Some(id) = &t.id
                && !e
                    .CurrentAutomationId()?
                    .iter()
                    .copied()
                    .eq(id.encode_utf16())
            {
                return Ok(false);
            }
            if let Some(name) = &t.name
                && !e.CurrentName()?.iter().copied().eq(name.encode_utf16())
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
    fn find(&self, t: &Target) -> Result<Option<IUIAutomationElement>> {
        let mut windows = Windows {
            pid: self.pid,
            handles: Vec::new(),
        };
        unsafe {
            EnumWindows(
                Some(collect),
                LPARAM((&mut windows as *mut Windows) as isize),
            )?
        }
        let mut found = None;
        let mut consider = |element: IUIAutomationElement| -> Result<()> {
            if self.matches(&element, t)? {
                ensure!(found.is_none(), "ambiguous desktop selector {t:?}");
                found = Some(element)
            }
            Ok(())
        };
        for hwnd in windows.handles {
            self.remaining()?;
            unsafe {
                let root = self.api.ElementFromHandle(hwnd)?;
                if root.CurrentProcessId()? as u32 != self.pid {
                    continue;
                }
                if let Some(name) = &t.window
                    && !root.CurrentName()?.iter().copied().eq(name.encode_utf16())
                {
                    continue;
                }
                if t.role == Role::Window {
                    consider(root)?;
                } else {
                    let controls =
                        root.FindAll(TreeScope_Descendants, &self.api.CreateTrueCondition()?)?;
                    let len = controls.Length()?;
                    ensure!(
                        (0..=4096).contains(&len),
                        "desktop control count exceeds limit"
                    );
                    for i in 0..len {
                        consider(controls.GetElement(i)?)?;
                    }
                }
            }
        }
        Ok(found)
    }
    fn get(&self, t: &Target) -> Result<IUIAutomationElement> {
        loop {
            if let Some(e) = self.find(t)? {
                return Ok(e);
            }
            ensure!(
                self.remaining()? > Duration::from_millis(40),
                "desktop selector timed out: {t:?}"
            );
            thread::sleep(Duration::from_millis(20))
        }
    }
    fn send(&self, hwnd: HWND, kind: u32, code: usize, flags: isize) -> Result<()> {
        let ms = self.remaining()?.as_millis().clamp(1, 2000) as u32;
        ensure!(
            owned(hwnd, self.pid),
            "keyboard target has no visible window owned by the child"
        );
        let r = unsafe {
            SendMessageTimeoutW(
                hwnd,
                kind,
                WPARAM(code),
                LPARAM(flags),
                SMTO_ABORTIFHUNG | SMTO_BLOCK,
                ms,
                None,
            )
        };
        ensure!(r.0 != 0, "desktop message timed out or failed");
        Ok(())
    }
    fn perform(&self, index: usize, a: &Action) -> Result<Frame> {
        let t = a.target();
        let e = self.get(t)?;
        self.remaining()?;
        unsafe {
            ensure!(
                !e.CurrentIsPassword()?.as_bool(),
                "refusing password control"
            );
            let enabled = e.CurrentIsEnabled()?.as_bool();
            ensure!(
                enabled || matches!(a, Action::Observe { .. }),
                "desktop target disabled"
            );
            let mut frame = Frame {
                action: index,
                role: t.role,
                name: e.CurrentName()?.to_string(),
                id: if t.id.is_some() {
                    Some(e.CurrentAutomationId()?.to_string())
                } else {
                    None
                },
                enabled,
                value: None,
                read_only: None,
                buttons: None,
                rgb: None,
            };
            ensure!(frame.name.len() <= 4096, "oversized accessibility label");
            if a.captures_value() || matches!(a, Action::Type { .. }) {
                let value: IUIAutomationValuePattern = e
                    .GetCurrentPatternAs(UIA_ValuePatternId)
                    .context("edit control lacks UI Automation ValuePattern")?;
                let read_only = value.CurrentIsReadOnly()?.as_bool();
                if a.captures_value() {
                    let until = Instant::now() + Duration::from_millis(350);
                    let raw = loop {
                        ensure!(
                            !e.CurrentIsPassword()?.as_bool(),
                            "refusing password control"
                        );
                        let raw = value.CurrentValue()?.to_string();
                        ensure!(raw.len() <= 65536, "edit value exceeds 64 KiB");
                        if matches!(a,Action::Observe{expect_value:Some(expected),..} if *expected!=raw)
                            && Instant::now() < until
                            && self.remaining()? > Duration::from_millis(100)
                        {
                            thread::sleep(Duration::from_millis(20));
                        } else {
                            break raw;
                        }
                    };
                    frame.value = Some(raw);
                    frame.read_only = Some(read_only);
                } else {
                    ensure!(!read_only, "edit control is read-only");
                }
            }
            self.remaining()?;
            ensure!(
                self.matches(&e, t)?,
                "desktop target changed during capture"
            );
            match a {
                Action::Observe {
                    visual: Some(region),
                    ..
                } => {
                    let hwnd = e.CurrentNativeWindowHandle()?;
                    let deadline =
                        Instant::now() + self.remaining()?.min(Duration::from_millis(1500));
                    let mut previous = None;
                    loop {
                        thread::sleep(Duration::from_millis(100).min(self.remaining()?));
                        ensure!(
                            owned(hwnd, self.pid),
                            "window changed before visual observation"
                        );
                        let rgb = capture(hwnd, region)?;
                        let stable = previous.as_ref() == Some(&rgb);
                        let pixels = region.rgb(&rgb)?;
                        let uniform = pixels
                            .as_chunks::<3>()
                            .0
                            .iter()
                            .all(|pixel| pixel == &pixels[..3]);
                        if (stable && !uniform)
                            || Instant::now() + Duration::from_millis(125) >= deadline
                        {
                            frame.rgb = Some(rgb);
                            break;
                        }
                        previous = Some(rgb);
                    }
                }
                Action::Wait { ms, .. } => {
                    thread::sleep(Duration::from_millis((*ms).into()).min(self.remaining()?))
                }
                Action::Resize { width, height, .. } => {
                    self.resize(e.CurrentNativeWindowHandle()?, *width, *height)?
                }
                Action::Chord { key, .. } => self.chord(e.CurrentNativeWindowHandle()?, key)?,
                Action::Pointer { x, y, gesture, .. } => {
                    self.pointer(e.CurrentNativeWindowHandle()?, *x, *y, gesture)?
                }
                Action::Catalog { .. } => {
                    let all = e.FindAll(TreeScope_Descendants, &self.api.CreateTrueCondition()?)?;
                    let count = all.Length()?;
                    ensure!((0..=4096).contains(&count), "desktop tree exceeds limit");
                    let mut names = vec![];
                    let button = Target {
                        role: Role::Button,
                        name: None,
                        id: None,
                        window: None,
                    };
                    for i in 0..count {
                        self.remaining()?;
                        let node = all.GetElement(i)?;
                        if self.matches(&node, &button)?
                            && node.CurrentIsEnabled()?.as_bool()
                            && !node.CurrentIsPassword()?.as_bool()
                        {
                            let name = node.CurrentName()?.to_string();
                            if super::label(&name) {
                                names.push(name)
                            }
                        }
                    }
                    names.sort();
                    frame.buttons = Some(names)
                }
                Action::Observe { .. } => {}
                Action::Invoke { .. } => {
                    let pattern: IUIAutomationInvokePattern =
                        e.GetCurrentPatternAs(UIA_InvokePatternId)?;
                    pattern.Invoke()?;
                }
                Action::Key { key, .. } => {
                    let hwnd = e.CurrentNativeWindowHandle()?;
                    let code = keycode(key).context("invalid key")?;
                    self.send(hwnd, WM_KEYDOWN, code, 1)?;
                    self.send(hwnd, WM_KEYUP, code, 0xc0000001u32 as isize)?;
                }
                Action::Type { text, .. } => {
                    let hwnd = e.CurrentNativeWindowHandle()?;
                    for unit in text.encode_utf16() {
                        self.send(hwnd, WM_CHAR, unit as usize, 1)?;
                    }
                }
                Action::Close { .. } => {
                    let hwnd = e.CurrentNativeWindowHandle()?;
                    self.remaining()?;
                    ensure!(
                        owned(hwnd, self.pid),
                        "close target no longer belongs to child"
                    );
                    PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0))?;
                }
            }
            Ok(frame)
        }
    }
}

fn run(pid: u32, process: OwnedHandle, actions: Vec<Action>, end: Instant) -> Result<Vec<Frame>> {
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
    }
    let _apartment = Apartment;
    let api = unsafe { CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER) }
        .context("Windows UI Automation unavailable")?;
    let driver = Driver {
        pid,
        api,
        end,
        process,
    };
    let mut frames = vec![];
    for (i, action) in actions.iter().enumerate() {
        let frame = driver
            .perform(i + 1, action)
            .with_context(|| format!("desktop action {} on {:?}", i + 1, action.target()))?;
        frames.push(frame);
    }
    Ok(frames)
}

pub fn drive(
    child: &mut Child,
    actions: &[Action],
    end: Instant,
    sample: &mut impl FnMut(&Child),
) -> Result<Vec<Frame>> {
    let pid = child.id();
    let process = child.as_handle().try_clone_to_owned()?;
    let actions = actions.to_vec();
    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .name("desktop-uia".into())
        .spawn(move || {
            let _ = tx.send(run(pid, process, actions, end));
        })?;
    loop {
        let left = end
            .checked_duration_since(Instant::now())
            .context("desktop step timed out")?;
        sample(child);
        match rx.recv_timeout(left.min(Duration::from_millis(20))) {
            Ok(r) => return r,
            Err(mpsc::RecvTimeoutError::Disconnected) => bail!("UI Automation worker stopped"),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if child.try_wait()?.is_some() {
                    return rx
                        .recv_timeout(left.min(Duration::from_secs(2)))
                        .context("desktop process exited before workflow completed")?;
                }
            }
        }
    }
}

fn capture(hwnd: HWND, region: &super::visual::Region) -> Result<String> {
    use windows_sys::Win32::{
        Foundation::RECT,
        Graphics::Gdi::*,
        Storage::Xps::{PW_CLIENTONLY, PrintWindow},
        UI::WindowsAndMessaging::{GetClientRect, PW_RENDERFULLCONTENT},
    };
    unsafe {
        let mut rect = RECT::default();
        ensure!(
            GetClientRect(hwnd.0, &mut rect) != 0,
            "cannot determine window dimensions"
        );
        let (w, h) = (usize::try_from(rect.right)?, usize::try_from(rect.bottom)?);
        ensure!(w > 0 && h > 0 && w * h <= 33554432, "invalid capture size");
        let mut info = BITMAPINFO::default();
        info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        info.bmiHeader.biWidth = rect.right;
        info.bmiHeader.biHeight = -rect.bottom;
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        let dc = CreateCompatibleDC(std::ptr::null_mut());
        ensure!(!dc.is_null(), "cannot create window capture context");
        let mut data = std::ptr::null_mut();
        let bitmap = CreateDIBSection(
            dc,
            &info,
            DIB_RGB_COLORS,
            &mut data,
            std::ptr::null_mut(),
            0,
        );
        if bitmap.is_null() {
            DeleteDC(dc);
            bail!("cannot create window capture bitmap")
        }
        let old = SelectObject(dc, bitmap);
        let result = if !old.is_null()
            && !data.is_null()
            && PrintWindow(hwnd.0, dc, PW_CLIENTONLY | PW_RENDERFULLCONTENT) != 0
            && GdiFlush() != 0
        {
            let pixels = std::slice::from_raw_parts(data.cast::<u8>(), w * h * 4);
            region.crop_bgra(pixels, w * 4, w, h)
        } else {
            Err(anyhow::anyhow!("window capture failed"))
        };
        SelectObject(dc, old);
        DeleteObject(bitmap);
        DeleteDC(dc);
        result
    }
}
