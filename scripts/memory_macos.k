// macOS has no Linux transparent huge page or glibc mallopt/malloc_trim policy.
namespace memory_abi;
fn set_process_option(option: i32, value: u64, arg3: u64, arg4: u64, arg5: u64) -> i32 {
    return 0;
}
fn set_malloc_option(param: i32, value: i32) -> i32 {
    return 0;
}
fn release_heap_pages(keep_bytes: u64) -> i32 {
    return 0;
}
