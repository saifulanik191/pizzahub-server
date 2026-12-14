/* One-off migration: align menuItems + categories with the assignment's
   6 canonical pizza categories. Safe to re-run (idempotent). */
const fs = require("fs");
const path = require("path");
const { MongoClient } = require("mongodb");

const uri = (fs.readFileSync(path.join(__dirname, ".env"), "utf8").match(/^MONGODB_URI=(.*)$/m) || [])[1].trim();

const CANONICAL = [
  "Classic Pizzas",
  "Vegetarian Pizzas",
  "Meat Lovers",
  "Specialty / Gourmet Pizzas",
  "Sides & Appetizers",
  "Beverages & Desserts",
];

// item-name based overrides (gourmet picks), then default category mapping
const NAME_OVERRIDE = {
  "Garlic White Pizza": "Specialty / Gourmet Pizzas",
  "Creamy White Chicken": "Specialty / Gourmet Pizzas",
  "Rustic Tomato Basil": "Specialty / Gourmet Pizzas",
};

const DEFAULT_MAP = {
  "Italian Pizzas": "Classic Pizzas",
  "Cheese Pizzas": "Classic Pizzas",
  "Veg Pizzas": "Vegetarian Pizzas",
  "Non-Veg Pizzas": "Meat Lovers",
  "Chicken Pizzas": "Meat Lovers",
};

(async () => {
  const client = new MongoClient(uri);
  await client.connect();
  const db = client.db("pizzahub");

  const items = await db.collection("menuItems").find({}).toArray();
  for (const item of items) {
    const next = NAME_OVERRIDE[item.name] || DEFAULT_MAP[item.category];
    if (next && item.category !== next) {
      await db.collection("menuItems").updateOne(
        { _id: item._id },
        { $set: { category: next } },
      );
      console.log(`renamed: ${item.name}: ${item.category} -> ${next}`);
    }
  }

  // categories collection -> canonical list (vendor dropdown)
  await db.collection("categories").deleteMany({});
  await db.collection("categories").insertMany(
    CANONICAL.map((name) => ({ name, createdAt: new Date() })),
  );
  console.log("categories collection ->", CANONICAL.join(", "));

  const cats = await db
    .collection("menuItems")
    .aggregate([{ $group: { _id: "$category", n: { $sum: 1 } } }])
    .toArray();
  console.log("final item categories:", JSON.stringify(cats));

  await client.close();
})().catch((e) => {
  console.error("ERROR:", e.message);
  process.exit(1);
});
