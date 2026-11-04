#[derive(Debug)]
pub struct Signature {
    pub name: String,
    pub sigs: Vec<String>,
    pub ignore_case: bool,
}
