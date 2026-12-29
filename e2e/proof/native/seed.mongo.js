db = db.getSiblingDB("proof");
db.customers.insertMany([
  { _id: 1, name: "Maya Patel", email: "maya.patel@example.com", ssn: "123-45-6789", phone: "555-014-2288" },
  { _id: 2, name: "Jordan Lee", email: "jordan.lee@example.com", ssn: "987-65-4321", phone: "555-014-3311" },
]);
