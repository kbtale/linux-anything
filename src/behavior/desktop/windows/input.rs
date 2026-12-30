use super::super::interaction::{Gesture, chord};
use super::{Driver, owned};
use ::windows::Win32::{
    Foundation::{HWND, RECT},
    UI::WindowsAndMessaging::*,
};
use anyhow::{Context, Result, ensure};
use std::{thread, time::Duration};

impl Driver {
    pub(super) fn resize(&self, hwnd: HWND, width: u16, height: u16) -> Result<()> {
        ensure!(owned(hwnd, self.pid), "resize target changed");
        unsafe {
            let (mut rect, mut client) = (RECT::default(), RECT::default());
            GetWindowRect(hwnd, &mut rect)?;
            GetClientRect(hwnd, &mut client)?;
            SetWindowPos(
                hwnd,
                None,
                0,
                0,
                i32::from(width) + rect.right - rect.left - client.right,
                i32::from(height) + rect.bottom - rect.top - client.bottom,
                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS,
            )?;
            loop {
                ensure!(owned(hwnd, self.pid), "resize target changed");
                GetClientRect(hwnd, &mut client)?;
                if (client.right, client.bottom) == (width.into(), height.into()) {
                    break;
                }
                self.remaining()?;
                thread::sleep(Duration::from_millis(15));
            }
        }
        Ok(())
    }

    pub(super) fn chord(&self, hwnd: HWND, key: &str) -> Result<()> {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
        let keys = chord(key).context("invalid chord")?;
        let mut input = Vec::new();
        unsafe {
            ensure!(
                owned(hwnd, self.pid) && GetForegroundWindow() == GetAncestor(hwnd, GA_ROOT),
                "shortcut requires the active child window"
            );
            for code in [16, 17, 18, 91, 92] {
                ensure!(GetAsyncKeyState(code) >= 0, "physical modifier is pressed");
            }
            for (seq, flags) in [
                (keys.clone(), 0),
                (keys.into_iter().rev().collect(), KEYEVENTF_KEYUP),
            ] {
                for vk in seq {
                    let mut item = INPUT {
                        r#type: INPUT_KEYBOARD,
                        ..Default::default()
                    };
                    item.Anonymous.ki = KEYBDINPUT {
                        wVk: vk,
                        dwFlags: flags,
                        ..Default::default()
                    };
                    input.push(item);
                }
            }
            let count = SendInput(
                input.len() as u32,
                input.as_ptr(),
                size_of::<INPUT>() as i32,
            ) as usize;
            if count > 0 && count < input.len() {
                let releases = &input[input.len() / 2..];
                SendInput(
                    releases.len() as u32,
                    releases.as_ptr(),
                    size_of::<INPUT>() as i32,
                );
            }
            ensure!(count == input.len(), "shortcut delivery failed");
        }
        Ok(())
    }

    pub(super) fn pointer(&self, hwnd: HWND, x: u16, y: u16, event: &Gesture) -> Result<()> {
        use windows_sys::Win32::Foundation::POINT;
        use windows_sys::Win32::Graphics::Gdi::{ClientToScreen, ScreenToClient};
        ensure!(owned(hwnd, self.pid), "pointer target changed");
        let mut rect = RECT::default();
        unsafe { GetClientRect(hwnd, &mut rect)? };
        let point = |x: u16, y: u16| -> Result<POINT> {
            ensure!(
                i32::from(x) < rect.right && i32::from(y) < rect.bottom,
                "pointer outside client area"
            );
            let mut p = POINT {
                x: x.into(),
                y: y.into(),
            };
            ensure!(
                unsafe { ClientToScreen(hwnd.0, &mut p) } != 0,
                "invalid client coordinates"
            );
            Ok(p)
        };
        let start = point(x, y)?;
        let hit = unsafe {
            WindowFromPoint(::windows::Win32::Foundation::POINT {
                x: start.x,
                y: start.y,
            })
        };
        ensure!(
            owned(hit, self.pid) && unsafe { GetAncestor(hit, GA_ROOT) } == hwnd,
            "pointer target is obscured"
        );
        let mut dest = hwnd;
        let local = |w: HWND, mut p: POINT| -> Result<POINT> {
            ensure!(
                unsafe { ScreenToClient(w.0, &mut p) } != 0,
                "invalid destination"
            );
            Ok(p)
        };
        for _ in 0..32 {
            let p = local(dest, start)?;
            let child = unsafe {
                ChildWindowFromPointEx(
                    dest,
                    ::windows::Win32::Foundation::POINT { x: p.x, y: p.y },
                    CWP_SKIPINVISIBLE | CWP_SKIPDISABLED | CWP_SKIPTRANSPARENT,
                )
            };
            if child == dest || child.0.is_null() {
                break;
            }
            ensure!(owned(child, self.pid), "foreign control");
            dest = child;
        }
        let pack = |p: POINT| ((p.x & 65535) | ((p.y & 65535) << 16)) as isize;
        let a = local(dest, start)?;
        let mut b = a;
        if let Gesture::Drag { x, y } = event {
            b = local(dest, point(*x, *y)?)?;
        }
        self.send(dest, WM_MOUSEMOVE, 0, pack(a))?;
        match event {
            Gesture::Hover => Ok(()),
            Gesture::Wheel { ticks } => self.send(
                dest,
                WM_MOUSEWHEEL,
                ((i32::from(*ticks) * 120) as u16 as usize) << 16,
                pack(start),
            ),
            _ => {
                let (down, up, flag) = if matches!(event, Gesture::Right) {
                    (WM_RBUTTONDOWN, WM_RBUTTONUP, 2)
                } else {
                    (WM_LBUTTONDOWN, WM_LBUTTONUP, 1)
                };
                self.send(dest, down, flag, pack(a))?;
                let motion = (|| -> Result<()> {
                    match event {
                        Gesture::Hold { ms } => thread::sleep(
                            Duration::from_millis((*ms).into()).min(self.remaining()?),
                        ),
                        Gesture::Drag { .. } => {
                            for i in 1..=12 {
                                self.send(
                                    dest,
                                    WM_MOUSEMOVE,
                                    flag,
                                    pack(POINT {
                                        x: a.x + (b.x - a.x) * i / 12,
                                        y: a.y + (b.y - a.y) * i / 12,
                                    }),
                                )?;
                                thread::sleep(Duration::from_millis(8));
                            }
                        }
                        _ => (),
                    }
                    Ok(())
                })();
                self.send(dest, up, 0, pack(b))?;
                motion?;
                if matches!(event, Gesture::Double) {
                    self.send(dest, WM_LBUTTONDBLCLK, 1, pack(b))?;
                    self.send(dest, WM_LBUTTONUP, 0, pack(b))?;
                }
                Ok(())
            }
        }
    }
}
