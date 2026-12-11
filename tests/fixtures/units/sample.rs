// A comment
pub struct Counter {
    count: u32,
}

impl Counter {
    pub fn add(&mut self, amount: u32, limit: u32) -> u32 {
        if self.count + amount > limit {
            self.count = limit;
        } else {
            self.count += amount;
        }
        self.count
    }

    pub fn get(&self) -> u32 {
        self.count
    }
}
