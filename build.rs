// migration 會編譯進執行檔，新增 SQL 檔時需重新編譯。
fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
