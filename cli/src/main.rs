//! KPP-Phantom user-mode diagnostic client.

mod abi;
mod modules;
mod winapi;

use abi::*;
use modules::ModuleMap;
use winapi::HANDLE;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const HELP: &str = "\
kpp-cli - KPP-Phantom user-mode diagnostic client

USAGE:
    kpp-cli <command> [args]

DIAGNOSTIC COMMANDS (require the loaded KppPhantom driver, run elevated):
    info                Show driver version, resolved tables and build info
    notify              Enumerate Ps notify callbacks (process/thread/image)
    ob                  Enumerate ObRegisterCallbacks object-handle callbacks
    fs                  Enumerate IoRegisterFsRegistrationChange callbacks
    all                 info + notify + ob + fs

NEUTRALIZATION COMMANDS (run elevated):
    hide                Ghost mode (default): disarm every callback entry in
                        place with `ret`; callback pointers stay untouched, so
                        pointer-diff / baseline EDR detectors see a clean table.
                        A 100 ms watchdog re-arms restored entries and newly
                        registered callbacks
    hide --ghost        Same as `hide` (entry disarm, pointers untouched)
    hide --phantom      Zero-edit mode: clear PspNotifyEnableMask and complete
                        the OB op-block rundown refs; no callback pointer, code
                        byte or flag is changed. Watchdog keeps it applied
    hide --nt           Legacy pointer swap: point every slot at a real
                        ntoskrnl `xor eax,eax; ret` function (detectable by
                        baseline-diff scanners)
    hide --own          Legacy pointer swap: stubs inside this driver
    restore             Restore every patched pointer, entry byte and mask
    restore-one <idx>   Restore one patch entry by index (see 'patches')
    patches             List recorded patches (field, original, replacement)
    runtime             Show notify-mask state and neutralization watchdog ticks
    guard               Show own-callback / IRP shield status (live own-entry audit)
    guard --verify      Run an immediate shield verification / self-heal pass

SERVICE COMMANDS (run elevated):
    install <path.sys>  Install and start the KPP-Phantom kernel service
    start               Start the KPP-Phantom kernel service
    stop                Stop the KPP-Phantom kernel service
    status              Query the service state
    uninstall           Stop and remove the KPP-Phantom kernel service

    help, --help, -h    Show this help
    --version           Show the client version
";

fn fmt_addr(value: u64) -> String {
    if value == 0 {
        "-".to_string()
    } else {
        format!("0x{:016X}", value)
    }
}

fn resolved_marker(flags: u32, bit: u32) -> &'static str {
    if flags & bit != 0 { "resolved" } else { "UNRESOLVED" }
}

fn kind_label(kind: u32) -> &'static str {
    match kind {
        KPP_NOTIFY_PROCESS => "PROCESS",
        KPP_NOTIFY_THREAD => "THREAD",
        KPP_NOTIFY_IMAGE => "IMAGE",
        _ => "UNKNOWN",
    }
}

fn print_info(handle: HANDLE) -> Result<(), String> {
    let info = winapi::get_info(handle)?;
    let version = format!("{}.{}", (info.version >> 8) & 0xFF, info.version & 0xFF);

    println!("KPP-Phantom driver interface (ABI {})", version);
    println!(
        "  driver image                  : {}  (size 0x{:X})",
        fmt_addr(info.driver_base),
        info.driver_size
    );
    println!(
        "  ntoskrnl                      : {}  (size 0x{:X}, build {})",
        fmt_addr(info.nt_base),
        info.nt_size,
        info.nt_build_number
    );
    println!(
        "  PspCreateProcessNotifyRoutine : {}  [{}]",
        fmt_addr(info.process_array),
        resolved_marker(info.flags, KPP_INFO_FLAG_PROCESS)
    );
    println!(
        "  PspCreateThreadNotifyRoutine  : {}  [{}]",
        fmt_addr(info.thread_array),
        resolved_marker(info.flags, KPP_INFO_FLAG_THREAD)
    );
    println!(
        "  PspLoadImageNotifyRoutine     : {}  [{}]",
        fmt_addr(info.image_array),
        resolved_marker(info.flags, KPP_INFO_FLAG_IMAGE)
    );
    println!(
        "  IopFsRegistrationChangeList   : {}  [{}]",
        fmt_addr(info.fs_list_head),
        resolved_marker(info.flags, KPP_INFO_FLAG_FS_LIST)
    );
    println!("  Ob callback-capable types     : {}", info.ob_type_count);
    println!("  access mode                   : audit by default; writes only after an explicit hide");
    Ok(())
}

fn print_notify(handle: HANDLE, modules: &ModuleMap) -> Result<(), String> {
    let info = winapi::get_info(handle)?;
    let response = winapi::enum_notify(handle)?;
    let count = (response.count as usize).min(KPP_NOTIFY_MAX_ENTRIES);

    let tables: [(&str, u32, u64); 3] = [
        ("PspCreateProcessNotifyRoutine", KPP_NOTIFY_PROCESS, info.process_array),
        ("PspCreateThreadNotifyRoutine", KPP_NOTIFY_THREAD, info.thread_array),
        ("PspLoadImageNotifyRoutine", KPP_NOTIFY_IMAGE, info.image_array),
    ];

    println!("Ps notify callbacks (read-only)");
    for (table_name, kind, table_addr) in tables {
        let group: Vec<&KppNotifyEntry> = response.entries[..count]
            .iter()
            .filter(|entry| entry.kind == kind)
            .collect();
        let addr_text = if table_addr == 0 {
            "UNRESOLVED".to_string()
        } else {
            fmt_addr(table_addr)
        };
        println!("\n{} @ {} - {} entry(s)", table_name, addr_text, group.len());
        if group.is_empty() {
            println!("  (none)");
            continue;
        }
        println!(
            "  {:>4}  {:<8} {:<18} {:<36} {:<18} {:<18}",
            "slot", "kind", "callback", "location", "context", "block"
        );
        for entry in group {
            let location = modules.resolve(entry.function);
            println!(
                "  {:>4}  {:<8} {:<18} {:<36} {:<18} {:<18}",
                entry.slot,
                kind_label(entry.kind),
                fmt_addr(entry.function),
                location,
                fmt_addr(entry.context),
                fmt_addr(entry.block)
            );
        }
    }
    Ok(())
}

fn format_operations(operations: u32) -> String {
    let mut parts: Vec<String> = Vec::new();
    if operations & 0x1 != 0 {
        parts.push("CREATE".to_string());
    }
    if operations & 0x2 != 0 {
        parts.push("DUPLICATE".to_string());
    }
    let known = operations & 0x3;
    if operations & !0x3 != 0 {
        parts.push(format!("OTHER(0x{:X})", operations & !0x3));
    }
    if known == 0 && operations == 0 {
        parts.push("NONE".to_string());
    }
    parts.join("|")
}

fn print_ob(handle: HANDLE, modules: &ModuleMap) -> Result<(), String> {
    let response = winapi::enum_ob(handle)?;
    let count = (response.count as usize).min(KPP_OB_MAX_ENTRIES);

    println!(
        "Object handle callbacks (ObRegisterCallbacks) - {} operation(s) across {} callback-capable type(s)",
        count, response.type_count
    );
    if count == 0 {
        println!("  (none)");
        return Ok(());
    }

    for entry in &response.entries[..count] {
        let type_name = wide_to_string(&entry.object_type_name, entry.object_type_name_chars as usize);
        let type_name = if type_name.is_empty() { "<unnamed>".to_string() } else { type_name };
        let altitude = wide_to_string(&entry.altitude, entry.altitude_chars as usize);
        let active = if entry.flags & KPP_OB_FLAG_ACTIVE != 0 { " [active]" } else { "" };
        println!(
            "\n  {:<10} altitude \"{}\"{}  operations {}  entry {}",
            type_name,
            altitude,
            active,
            format_operations(entry.operations),
            fmt_addr(entry.list_entry)
        );
        if entry.pre_operation != 0 {
            println!(
                "    pre       {}  {}",
                fmt_addr(entry.pre_operation),
                modules.resolve(entry.pre_operation)
            );
        } else {
            println!("    pre       -");
        }
        if entry.post_operation != 0 {
            println!(
                "    post      {}  {}",
                fmt_addr(entry.post_operation),
                modules.resolve(entry.post_operation)
            );
        } else {
            println!("    post      -");
        }
        println!(
            "    context   {}  type {}",
            fmt_addr(entry.registration_context),
            fmt_addr(entry.object_type)
        );
    }
    Ok(())
}

fn print_fs(handle: HANDLE, modules: &ModuleMap) -> Result<(), String> {
    let info = winapi::get_info(handle)?;
    let response = winapi::enum_fs(handle)?;
    let count = (response.count as usize).min(KPP_FS_MAX_ENTRIES);

    println!(
        "File-system registration-change callbacks (IoRegisterFsRegistrationChange) - {} entry(s)",
        count
    );
    let list_head = if info.fs_list_head == 0 {
        "UNRESOLVED".to_string()
    } else {
        fmt_addr(info.fs_list_head)
    };
    println!("  IopFsRegistrationChangeList @ {}", list_head);
    if count == 0 {
        println!("  (none)");
        return Ok(());
    }

    println!(
        "  {:<18} {:<30} {:<18} {:<32} {:<18}",
        "entry", "driver", "callback", "location", "driver object"
    );
    for entry in &response.entries[..count] {
        let driver = if entry.flags & KPP_FS_FLAG_DRIVER_NAMED != 0 {
            let name = wide_to_string(&entry.driver_name, entry.driver_name_chars as usize);
            if name.is_empty() { "<unnamed>".to_string() } else { name }
        } else {
            "<unresolved>".to_string()
        };
        println!(
            "  {:<18} {:<30} {:<18} {:<32} {:<18}",
            fmt_addr(entry.entry_address),
            driver,
            fmt_addr(entry.callback),
            modules.resolve(entry.callback),
            fmt_addr(entry.driver_object)
        );
    }
    Ok(())
}

fn kind_name(kind: u32) -> &'static str {
    match kind {
        KPP_PATCH_KIND_NOTIFY => "NOTIFY",
        KPP_PATCH_KIND_OB_PRE => "OB_PRE",
        KPP_PATCH_KIND_OB_POST => "OB_POST",
        KPP_PATCH_KIND_ENTRY_VOID => "ENTRY_RET",
        KPP_PATCH_KIND_ENTRY_ZERO => "ENTRY_ZERO",
        KPP_PATCH_KIND_MASK_NOTIFY => "MASK_NOTIFY",
        KPP_PATCH_KIND_OB_RUNDOWN => "OB_RUNDOWN",
        _ => "?",
    }
}

fn is_entry_kind(kind: u32) -> bool {
    kind == KPP_PATCH_KIND_ENTRY_VOID || kind == KPP_PATCH_KIND_ENTRY_ZERO
}

fn is_value_kind(kind: u32) -> bool {
    kind == KPP_PATCH_KIND_MASK_NOTIFY || kind == KPP_PATCH_KIND_OB_RUNDOWN
}

fn fmt_head(value: u64) -> String {
    format!(
        "bytes {:02X} {:02X} {:02X} {:02X}",
        value & 0xFF,
        (value >> 8) & 0xFF,
        (value >> 16) & 0xFF,
        (value >> 24) & 0xFF
    )
}

fn table_name(table: u32) -> &'static str {
    match table {
        KPP_PATCH_TABLE_PROCESS => "process",
        KPP_PATCH_TABLE_THREAD => "thread",
        KPP_PATCH_TABLE_IMAGE => "image",
        KPP_PATCH_TABLE_OB => "ob",
        KPP_PATCH_TABLE_NOTIFY_MASK => "mask",
        _ => "?",
    }
}

fn print_hide_counts(label: &str, r: &KppHideResponse) {
    let mode = match r.mode {
        KPP_HIDE_MODE_NT => "ntoskrnl",
        KPP_HIDE_MODE_GHOST => "ghost",
        KPP_HIDE_MODE_PHANTOM => "phantom",
        _ => "own",
    };
    println!(
        "{:<16} patched={} skipped={} failed={} active={} mode={}",
        label, r.patched, r.skipped, r.failed, r.total_active, mode
    );
}

fn run_hide(handle: HANDLE, mode: u32) -> Result<(), String> {
    let notify = winapi::hide_notify(handle, mode)?;
    print_hide_counts("notify callbacks", &notify);
    let ob = winapi::hide_ob(handle, mode)?;
    print_hide_counts("ob callbacks", &ob);
    println!("total active patches: {}", ob.total_active);
    Ok(())
}

fn run_restore(handle: HANDLE, index: Option<u32>) -> Result<(), String> {
    match index {
        None => {
            let r = winapi::restore_all(handle)?;
            println!(
                "restore all: restored={} failed={} remaining_active={}",
                r.patched, r.failed, r.total_active
            );
        }
        Some(i) => {
            let r = winapi::restore_one(handle, i)?;
            println!(
                "restore one [{}]: restored={} skipped={} failed={} remaining_active={}",
                i, r.patched, r.skipped, r.failed, r.total_active
            );
        }
    }
    Ok(())
}

fn print_patches(handle: HANDLE, modules: &ModuleMap) -> Result<(), String> {
    let response = winapi::patch_status(handle)?;
    let count = (response.count as usize).min(KPP_PATCH_MAX);
    println!("recorded patches: {}", count);
    if count == 0 {
        println!("  (none)");
        return Ok(());
    }
    println!(
        "  {:>4}  {:<10} {:<8} {:<5} {:<18} {:<26} {:<26}",
        "idx", "kind", "table", "slot", "field", "original", "replacement"
    );
    for (i, rec) in response.records[..count].iter().enumerate() {
        let state = if rec.active != 0 { "" } else { "  [restored]" };
        let (original, replacement) = if is_entry_kind(rec.kind) {
            (fmt_head(rec.original), fmt_head(rec.replacement))
        } else if is_value_kind(rec.kind) {
            (format!("0x{:X}", rec.original), format!("0x{:X}", rec.replacement))
        } else {
            (
                format!("{} {}", fmt_addr(rec.original), modules.resolve(rec.original)),
                format!("{} {}", fmt_addr(rec.replacement), modules.resolve(rec.replacement)),
            )
        };
        println!(
            "  {:>4}  {:<10} {:<8} {:<5} {:<18} {:<26} {:<26}{}",
            i,
            kind_name(rec.kind),
            table_name(rec.table),
            rec.slot,
            fmt_addr(rec.field),
            original,
            replacement,
            state
        );
    }
    Ok(())
}

fn print_runtime(handle: HANDLE) -> Result<(), String> {
    let s = winapi::runtime_status(handle)?;
    let mut flags: Vec<&str> = Vec::new();
    if s.flags & KPP_RUNTIME_FLAG_MASK_RESOLVED != 0 {
        flags.push("notify-mask-resolved");
    }
    if s.flags & KPP_RUNTIME_FLAG_WATCHDOG != 0 {
        flags.push("watchdog-running");
    }

    println!("runtime status");
    println!(
        "  flags                         : {}",
        if flags.is_empty() { "none".to_string() } else { flags.join(", ") }
    );
    println!(
        "  PspNotifyEnableMask           : {}  value=0x{:X}  masked={}",
        fmt_addr(s.notify_mask),
        s.notify_mask_value,
        if s.notify_mask_patched != 0 { "yes" } else { "no" }
    );
    println!("  watchdog ticks                : {}", s.watchdog_runs);
    Ok(())
}

fn print_guard(handle: HANDLE, verify: bool) -> Result<(), String> {
    let g = if verify {
        winapi::guard_verify(handle)?
    } else {
        winapi::guard_status(handle)?
    };
    let mut flags: Vec<&str> = Vec::new();
    if g.flags & KPP_GUARD_FLAG_INSTALLED != 0 {
        flags.push("installed");
    }
    if g.flags & KPP_GUARD_FLAG_THREAD != 0 {
        flags.push("watchdog-running");
    }
    if g.flags & KPP_GUARD_FLAG_CODE_GUARDED != 0 {
        flags.push("code-guarded");
    }
    if g.flags & KPP_GUARD_FLAG_DISPATCH_GUARDED != 0 {
        flags.push("dispatch-guarded");
    }

    println!("own-callback / IRP shield");
    println!(
        "  status                         : {}",
        if g.flags & KPP_GUARD_FLAG_INSTALLED != 0 { "ACTIVE" } else { "inactive" }
    );
    println!(
        "  flags                          : {}",
        if flags.is_empty() { "none".to_string() } else { flags.join(", ") }
    );
    println!("  driver object                  : {}", fmt_addr(g.driver_object));
    println!(
        "  driver image                   : {}  (size 0x{:X})",
        fmt_addr(g.driver_start),
        g.driver_size
    );
    println!("  device object                  : {}", fmt_addr(g.device_object));
    println!(
        "  own entries in enumerable callback registries : {}",
        g.own_callback_entries
    );
    println!(
        "  guarded dispatch slots         : {}  (IRP_MJ 0..27)",
        g.dispatch_slots
    );
    println!(
        "  guarded executable sections    : {}  ({} bytes)",
        g.code_sections, g.code_bytes
    );
    println!("  watchdog passes                : {}", g.ticks);
    println!(
        "  restores                       : dispatch={} device={} symlink={} code_pages={} code_bytes={}",
        g.dispatch_restores,
        g.device_restores,
        g.symlink_restores,
        g.code_pages_restored,
        g.code_bytes_restored
    );
    println!("  last pass mismatched pages     : {}", g.last_mismatch_pages);
    Ok(())
}

fn run_guard(arg: Option<&str>) -> Result<(), String> {
    let verify = match arg {
        None => false,
        Some("--verify") => true,
        Some(other) => {
            return Err(format!(
                "unknown guard option '{}' (use 'guard' or 'guard --verify')",
                other
            ))
        }
    };
    let handle = winapi::open_device()?;
    let result = print_guard(handle, verify);
    winapi::close_device(handle);
    result
}

fn run_control(command: &str, arg: Option<&str>, mode: u32) -> Result<(), String> {
    let handle = winapi::open_device()?;
    let modules = ModuleMap::load();
    let result = match command {
        "hide" => run_hide(handle, mode),
        "restore" => run_restore(handle, None),
        "restore-one" => {
            let text = arg.ok_or_else(|| "restore-one requires a patch index (see 'patches')".to_string())?;
            let index: u32 = text
                .parse()
                .map_err(|_| format!("invalid patch index '{}'", text))?;
            run_restore(handle, Some(index))
        }
        "patches" => print_patches(handle, &modules),
        "runtime" => print_runtime(handle),
        _ => Err(format!("unknown command '{}'", command)),
    };
    winapi::close_device(handle);
    result
}

fn run_diagnostics(command: &str) -> Result<(), String> {
    let handle = winapi::open_device()?;
    let modules = ModuleMap::load();
    let result = match command {
        "info" => print_info(handle),
        "notify" => print_notify(handle, &modules),
        "ob" => print_ob(handle, &modules),
        "fs" => print_fs(handle, &modules),
        "all" => {
            println!("KPP-Phantom snapshot - {} loaded module(s) indexed\n", modules.module_count());
            print_info(handle)
                .and_then(|_| { println!(); print_notify(handle, &modules) })
                .and_then(|_| { println!(); print_ob(handle, &modules) })
                .and_then(|_| { println!(); print_fs(handle, &modules) })
        }
        _ => Err(format!("unknown command '{}'", command)),
    };
    winapi::close_device(handle);
    result
}

fn run(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        println!("{}", HELP);
        return Ok(());
    }

    match args[0].as_str() {
        "help" | "--help" | "-h" => {
            println!("{}", HELP);
            Ok(())
        }
        "--version" | "-V" => {
            println!("kpp-cli {}", VERSION);
            Ok(())
        }
        "install" => {
            if args.len() < 2 {
                return Err("install requires a path to KppPhantom.sys (usage: kpp-cli install <path.sys>)".to_string());
            }
            winapi::install_service(&args[1])?;
            println!("next: run 'kpp-cli info' (elevated) to query the driver");
            Ok(())
        }
        "start" => winapi::start_service(),
        "stop" => winapi::stop_service(),
        "uninstall" => winapi::uninstall_service(),
        "status" => {
            let state = winapi::service_state()?;
            println!("{}", state);
            Ok(())
        }
        "info" | "notify" | "ob" | "fs" | "all" => run_diagnostics(&args[0]),
        "hide" => {
            let mode = match args.get(1).map(|s| s.as_str()) {
                Some("--nt") => KPP_HIDE_MODE_NT,
                Some("--own") => KPP_HIDE_MODE_OWN,
                Some("--ghost") | None => KPP_HIDE_MODE_GHOST,
                Some("--phantom") => KPP_HIDE_MODE_PHANTOM,
                Some(other) => return Err(format!("unknown hide option '{}' (use --ghost, --phantom, --own or --nt)", other)),
            };
            run_control("hide", None, mode)
        }
        "restore" | "patches" | "runtime" => run_control(&args[0], None, KPP_HIDE_MODE_OWN),
        "restore-one" => run_control("restore-one", args.get(1).map(|s| s.as_str()), KPP_HIDE_MODE_OWN),
        "guard" => run_guard(args.get(1).map(|s| s.as_str())),
        other => Err(format!("unknown command '{}' (run 'kpp-cli --help')", other)),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(err) = run(&args) {
        eprintln!("error: {}", err);
        if args.first().map(|s| s.as_str()) == Some("install") {
            eprintln!("hint: run from an elevated prompt; on a test VM enable test signing and reboot first");
        }
        std::process::exit(1);
    }
}
