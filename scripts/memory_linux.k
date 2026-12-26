// Linux x86_64 and arm64. Pass every prctl argument at native word width.
namespace memory_abi;
extern fn set_process_option(option: i32, value: u64, arg3: u64, arg4: u64, arg5: u64) -> i32 = "prctl";
extern fn set_malloc_option(param: i32, value: i32) -> i32 = "mallopt";
extern fn release_heap_pages(keep_bytes: u64) -> i32 = "malloc_trim";
