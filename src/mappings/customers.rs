use std::collections::HashMap;

use crate::models::customer::CustomerMappingFile;

#[derive(Debug, Clone)]
pub struct CustomerIndex {
    pub customers: HashMap<String, CustomerMappingFile>,
}

impl CustomerIndex {
    pub fn new() -> Self {
        Self {
            customers: HashMap::new(),
        }
    }

    pub fn get(&self, customer_id: &str) -> Option<&CustomerMappingFile> {
        self.customers.get(customer_id)
    }

    pub fn all_customers(&self) -> impl Iterator<Item = &CustomerMappingFile> {
        self.customers.values()
    }

    pub fn len(&self) -> usize {
        self.customers.len()
    }
}
