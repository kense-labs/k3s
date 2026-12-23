namespace ieee_crc;

fn table_index(state: u32, byte_value: u8) -> u32
    ensures bounded: result <= 255
    ensures low: result == ((state ^ byte_value) & 255)
{
    return (state ^ byte_value) & 255;
}
