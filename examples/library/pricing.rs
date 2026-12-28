#[no_mangle]
pub extern "C" fn quote_cents(unit: i32, quantity: i32) -> i32 {
    if unit < 0 || quantity < 0 {
        return -1;
    }
    unit.checked_mul(quantity).unwrap_or(-1)
}
