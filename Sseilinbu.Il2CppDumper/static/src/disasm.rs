//! capstone 5 的最小 FFI 封装：只做 x86-64 反汇编，输出 mnemonic/op_str 文本。
//!
//! 动态加载 `capstone.dll`（默认找 Python 包里的那份，可用 CAPSTONE_DLL 覆盖）。
//! 目前不解析 detail（操作数结构），调用方按文本操作数解析，等语义分析需要时再扩展。

use std::ffi::{c_char, c_void, CStr};
use std::sync::OnceLock;

use windows::core::{PCSTR, PCWSTR};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

const CS_ARCH_X86: u32 = 3;
const CS_MODE_64: u32 = 8;

#[repr(C)]
struct CsInsn {
    id: u32,
    address: u64,
    size: u16,
    bytes: [u8; 24],
    mnemonic: [c_char; 32],
    op_str: [c_char; 160],
    detail: *mut c_void,
}

type CsOpen = unsafe extern "C" fn(u32, u32, *mut usize) -> i32;
type CsDisasm = unsafe extern "C" fn(usize, *const u8, usize, u64, usize, *mut *mut CsInsn) -> usize;
type CsFree = unsafe extern "C" fn(*mut CsInsn, usize);
type CsClose = unsafe extern "C" fn(*mut usize) -> i32;

struct CapstoneApi {
    open: CsOpen,
    disasm: CsDisasm,
    free: CsFree,
    close: CsClose,
}

static API: OnceLock<Result<CapstoneApi, String>> = OnceLock::new();

fn api() -> Result<&'static CapstoneApi, String> {
    API.get_or_init(load_api).as_ref().map_err(|e| e.clone())
}

fn load_api() -> Result<CapstoneApi, String> {
    let path = capstone_path()?;
    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let module =
        unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())) }.map_err(|e| format!("LoadLibraryW({}) 失败: {e}", path))?;
    let get = |name: &str| -> Result<usize, String> {
        let cname = std::ffi::CString::new(name).unwrap();
        let p = unsafe { GetProcAddress(module, PCSTR(cname.as_ptr().cast())) }
            .ok_or_else(|| format!("capstone.dll 缺少导出 {name}"))?;
        Ok(p as usize)
    };
    Ok(CapstoneApi {
        open: unsafe { std::mem::transmute::<usize, CsOpen>(get("cs_open")?) },
        disasm: unsafe { std::mem::transmute::<usize, CsDisasm>(get("cs_disasm")?) },
        free: unsafe { std::mem::transmute::<usize, CsFree>(get("cs_free")?) },
        close: unsafe { std::mem::transmute::<usize, CsClose>(get("cs_close")?) },
    })
}

fn capstone_path() -> Result<String, String> {
    if let Ok(p) = std::env::var("CAPSTONE_DLL") {
        if std::path::Path::new(&p).is_file() {
            return Ok(p);
        }
    }
    let local = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("capstone.dll")));
    if let Some(p) = local {
        if p.is_file() {
            return Ok(p.display().to_string());
        }
    }
    let default = r"D:\Program Files\Python313\Lib\site-packages\capstone\lib\capstone.dll";
    if std::path::Path::new(default).is_file() {
        return Ok(default.to_string());
    }
    Err("找不到 capstone.dll（可用 CAPSTONE_DLL 指定路径）".into())
}

/// 一条反汇编指令。
#[derive(Debug, Clone)]
pub struct Insn {
    pub address: u64,
    pub size: u8,
    pub mnemonic: String,
    pub op_str: String,
    pub bytes: Vec<u8>,
}

impl Insn {
    pub fn text(&self) -> String {
        if self.op_str.is_empty() {
            self.mnemonic.clone()
        } else {
            format!("{} {}", self.mnemonic, self.op_str)
        }
    }
}

pub struct Disassembler {
    handle: usize,
}

impl Disassembler {
    pub fn new() -> Result<Self, String> {
        let a = api()?;
        let mut handle = 0usize;
        let err = unsafe { (a.open)(CS_ARCH_X86, CS_MODE_64, &mut handle) };
        if err != 0 {
            return Err(format!("cs_open 失败: {err}"));
        }
        Ok(Self { handle })
    }

    /// 反汇编一段机器码。`count=0` 表示不限条数（按 capstone 语义）。
    pub fn disasm(&self, code: &[u8], address: u64, count: usize) -> Result<Vec<Insn>, String> {
        let a = api()?;
        let mut ptr: *mut CsInsn = std::ptr::null_mut();
        let n = unsafe {
            (a.disasm)(
                self.handle,
                code.as_ptr(),
                code.len(),
                address,
                count,
                &mut ptr as *mut _,
            )
        };
        if n == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let ins = unsafe { &*ptr.add(i) };
            let mnemonic = unsafe { CStr::from_ptr(ins.mnemonic.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            let op_str = unsafe { CStr::from_ptr(ins.op_str.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            out.push(Insn {
                address: ins.address,
                size: ins.size as u8,
                mnemonic,
                op_str,
                bytes: ins.bytes[..ins.size as usize].to_vec(),
            });
        }
        unsafe { (a.free)(ptr, n) };
        Ok(out)
    }
}

impl Drop for Disassembler {
    fn drop(&mut self) {
        if self.handle != 0 {
            if let Ok(a) = api() {
                unsafe { (a.close)(&mut self.handle) };
            }
        }
    }
}
