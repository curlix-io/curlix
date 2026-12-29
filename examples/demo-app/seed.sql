-- Seeded demo data. Proper dummy names, example.com addresses,
-- 555-01xx phones, never-issued-style SSNs. No real person's data.
-- Loaded once by the Postgres image on first database init; reset
-- with: docker compose -f examples/demo-app/docker-compose.yml down -v
CREATE TABLE customers (
    id        INT PRIMARY KEY,
    full_name TEXT NOT NULL,
    email     TEXT NOT NULL,
    ssn       TEXT NOT NULL,
    phone     TEXT NOT NULL,
    city      TEXT NOT NULL
);

INSERT INTO customers (id, full_name, email, ssn, phone, city) VALUES
    (1, 'Maya Patel',  'maya.patel@example.com',  '123-45-6789', '555-0142', 'Austin'),
    (2, 'Jordan Lee',  'jordan.lee@example.com',  '234-56-7890', '555-0177', 'Denver'),
    (3, 'Priya Nair',  'priya.nair@example.com',  '345-67-8901', '555-0119', 'Seattle'),
    (4, 'Sam Ortiz',   'sam.ortiz@example.com',   '456-78-9012', '555-0163', 'Chicago'),
    (5, 'Elena Rossi', 'elena.rossi@example.com', '567-89-0123', '555-0128', 'Portland'),
    (6, 'Tom Becker',  'tom.becker@example.com',  '678-90-1234', '555-0155', 'Boston');

-- Unclassified business data: this is what should pass through
-- unchanged on the governed path.
CREATE TABLE orders (
    id          INT PRIMARY KEY,
    customer_id INT NOT NULL REFERENCES customers (id),
    item        TEXT NOT NULL,
    amount_usd  NUMERIC(10, 2) NOT NULL
);

INSERT INTO orders (id, customer_id, item, amount_usd) VALUES
    (1, 1, 'Notebook', 12.50),
    (2, 2, 'Desk lamp', 39.99),
    (3, 3, 'Water bottle', 18.25),
    (4, 1, 'Pen set', 8.75);
