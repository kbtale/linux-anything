use super::*;
use libloading::Library;
use std::{
    ffi::{CStr, CString, c_char, c_void},
    ptr,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
};

type Ptr = *mut c_void;
type Name = *const c_char;
type Callback = extern "C" fn(u32, Ptr) -> i32;
type GetBuffer = unsafe extern "C" fn(Ptr, u32) -> Ptr;
type Close = unsafe extern "C" fn(Ptr) -> i32;

struct Client(Ptr, Close);
impl Drop for Client {
    fn drop(&mut self) {
        unsafe {
            (self.1)(self.0);
        }
    }
}

fn library() -> Result<Library> {
    unsafe {
        let lib =
            Library::new("libjack.so.0").context("install PipeWire JACK and run under pw-jack")?;
        let mut info = std::mem::zeroed();
        let open = lib.get::<Ptr>(b"jack_client_open")?;
        ensure!(
            libc::dladdr(*open, &mut info) != 0
                && !info.dli_fname.is_null()
                && CStr::from_ptr(info.dli_fname)
                    .to_bytes()
                    .windows(8)
                    .any(|s| s == b"pipewire"),
            "use PipeWire's JACK library via pw-jack"
        );
        Ok(lib)
    }
}

fn client(lib: &Library) -> Result<Client> {
    unsafe {
        let open =
            lib.get::<unsafe extern "C" fn(Name, u32, *mut u32, ...) -> Ptr>(b"jack_client_open")?;
        let close = *lib.get::<Close>(b"jack_client_close")?;
        let mut status = 0;
        let ptr = open(c"linux-anything".as_ptr(), 1, &mut status);
        ensure!(!ptr.is_null(), "PipeWire connection failed ({status})");
        Ok(Client(ptr, close))
    }
}

fn ports(lib: &Library, client: &Client) -> Result<Vec<String>> {
    let mut names = vec![];
    unsafe {
        let list = lib.get::<unsafe extern "C" fn(Ptr, Name, Name, libc::c_ulong) -> *const Name>(
            b"jack_get_ports",
        )?;
        let free = lib.get::<unsafe extern "C" fn(Ptr)>(b"jack_free")?;
        let table = list(
            client.0,
            ptr::null(),
            c"32 bit float mono audio".as_ptr(),
            0,
        );
        if !table.is_null() {
            let mut port = table;
            while !(*port).is_null() {
                names.push(CStr::from_ptr(*port).to_string_lossy().into_owned());
                port = port.add(1);
            }
            free(table as Ptr);
        }
    }
    Ok(names)
}

pub fn devices() -> Result<Value> {
    let lib = library()?;
    let conn = client(&lib)?;
    let ports = ports(&lib, &conn)?;
    Ok(json!({"driver":"PipeWire/JACK","ports":ports}))
}

struct AudioThread {
    buffers: Mutex<(Buffer, Buffer)>,
    ports: [Ptr; 4],
    get: GetBuffer,
    ready: AtomicBool,
    done: AtomicBool,
    xruns: AtomicU32,
}

extern "C" fn process(n: u32, arg: Ptr) -> i32 {
    let state = unsafe { &*(arg as *const AudioThread) };
    let data = state
        .ports
        .map(|p| unsafe { (state.get)(p, n).cast::<f32>() });
    if n == 0 || n > 96000 || data.iter().any(|p| p.is_null()) {
        return 1;
    }
    let frames = n as usize;
    unsafe {
        for port in &data[..2] {
            ptr::write_bytes(*port, 0, frames)
        }
    }
    if !state.ready.load(Ordering::Acquire) {
        return 0;
    }
    let Ok(mut guard) = state.buffers.try_lock() else {
        return 1;
    };
    let (play, record) = &mut *guard;
    let output = play.block(frames);
    let input = record.block(frames);
    for ch in 0..2 {
        unsafe {
            for (i, pair) in play.pcm[output.clone()]
                .as_chunks::<2>()
                .0
                .iter()
                .enumerate()
            {
                *data[ch].add(i) = f32::from(pair[ch]) / 32768.0
            }
            for (i, pair) in record.pcm[input.clone()]
                .as_chunks_mut::<2>()
                .0
                .iter_mut()
                .enumerate()
            {
                pair[ch] = convert(*data[ch + 2].add(i))
            }
        }
    }
    if play.done() {
        state.done.store(true, Ordering::Release)
    }
    0
}

extern "C" fn xrun(arg: Ptr) -> i32 {
    let state = unsafe { &*(arg as *const AudioThread) };
    if state.ready.load(Ordering::Acquire) {
        state.xruns.fetch_add(1, Ordering::Relaxed);
    }
    0
}

pub fn run(r: &Route, play: Buffer, record: Buffer) -> Result<(Buffer, Buffer, u32)> {
    let lib = library()?;
    let mut state = Box::new(AudioThread {
        buffers: Mutex::new((play, record)),
        ports: [ptr::null_mut(); 4],
        get: unsafe { *lib.get(b"jack_port_get_buffer")? },
        ready: AtomicBool::new(false),
        done: AtomicBool::new(false),
        xruns: AtomicU32::new(0),
    });
    let conn = client(&lib)?;
    let available = ports(&lib, &conn)?;
    let endpoints = ["playback_FL", "playback_FR", "monitor_FL", "monitor_FR"]
        .map(|port| format!("{}:{port}", r.output));
    for name in &endpoints {
        ensure!(
            available.contains(name),
            "missing PipeWire port {name}, available {available:?}"
        )
    }
    unsafe {
        let register =
            lib.get::<unsafe extern "C" fn(Ptr, Name, Name, libc::c_ulong, libc::c_ulong) -> Ptr>(
                b"jack_port_register",
            )?;
        let rate = lib.get::<unsafe extern "C" fn(Ptr) -> u32>(b"jack_get_sample_rate")?;
        let process_cb = lib
            .get::<unsafe extern "C" fn(Ptr, Callback, Ptr) -> i32>(b"jack_set_process_callback")?;
        let xrun_cb = lib.get::<unsafe extern "C" fn(Ptr, extern "C" fn(Ptr) -> i32, Ptr) -> i32>(
            b"jack_set_xrun_callback",
        )?;
        let activate = lib.get::<unsafe extern "C" fn(Ptr) -> i32>(b"jack_activate")?;
        let name = lib.get::<unsafe extern "C" fn(Ptr) -> Name>(b"jack_port_name")?;
        let connect = lib.get::<unsafe extern "C" fn(Ptr, Name, Name) -> i32>(b"jack_connect")?;
        ensure!(rate(conn.0) == 48000, "PipeWire graph must run at 48000 Hz");
        for (i, slot) in state.ports.iter_mut().enumerate() {
            let label = CString::new(format!("channel{i}"))?;
            *slot = register(
                conn.0,
                label.as_ptr(),
                c"32 bit float mono audio".as_ptr(),
                if i < 2 { 2 } else { 1 },
                0,
            );
            ensure!(!slot.is_null(), "cannot register audio port");
        }
        let arg = ptr::from_ref(&*state) as Ptr;
        ensure!(
            process_cb(conn.0, process, arg) == 0
                && xrun_cb(conn.0, xrun, arg) == 0
                && activate(conn.0) == 0,
            "cannot start PipeWire callbacks"
        );
        for (i, target) in endpoints.iter().enumerate() {
            let external = CString::new(target.as_str())?;
            let local = name(state.ports[i]);
            let (a, b) = if i < 2 {
                (local, external.as_ptr())
            } else {
                (external.as_ptr(), local)
            };
            ensure!(connect(conn.0, a, b) == 0, "cannot connect {target}");
        }
        std::thread::sleep(Duration::from_millis(150));
        state.ready.store(true, Ordering::Release);
        let start = Instant::now();
        while !state.done.load(Ordering::Acquire) && start.elapsed() < TIMEOUT {
            std::thread::sleep(Duration::from_millis(5))
        }
        std::thread::sleep(Duration::from_millis(350));
        ensure!(rate(conn.0) == 48000, "PipeWire sample rate changed");
    }
    drop(conn);
    let (play, record) = state.buffers.into_inner().unwrap();
    Ok((play, record, state.xruns.load(Ordering::Relaxed)))
}
