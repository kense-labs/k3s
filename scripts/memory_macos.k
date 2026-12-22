// macOS has no Linux transparent huge page policy.
namespace memory_abi;
fn set_process_option(option: i32, value: u64, arg3: u64, arg4: u64, arg5: u64) -> i32 {
    return 0;
}
