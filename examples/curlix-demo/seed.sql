-- Seeded demo customers. Proper dummy names, example.com addresses,
-- 555-01xx phones, never-issued-style SSNs. No real person's data.
CREATE TABLE customers (
    id INT PRIMARY KEY,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    ssn TEXT NOT NULL,
    phone TEXT NOT NULL,
    city TEXT NOT NULL
);

INSERT INTO customers (id, full_name, email, ssn, phone, city) VALUES
    (1, 'Maya Patel', 'maya.patel@example.com', '123-45-6789', '555-0142', 'Austin'),
    (2, 'Jordan Lee', 'jordan.lee@example.com', '234-56-7890', '555-0177', 'Denver'),
    (3, 'Priya Nair', 'priya.nair@example.com', '345-67-8901', '555-0119', 'Seattle');
