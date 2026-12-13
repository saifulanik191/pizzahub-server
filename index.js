import express from "express";
import "dotenv/config";
import { MongoClient, ObjectId } from "mongodb";
import cors from "cors";
import { createRemoteJWKSet, jwtVerify } from "jose";

const app = express();
app.use(cors());
app.use(express.json());

const port = process.env.PORT || 8000;

const client = new MongoClient(process.env.MONGODB_URI);
let groupCollection;

// ============ NEW: Pizza menu er jonno duti notun collection ============
// menuItems  -> vendor ra je pizza item add korbe (image er "Add Menu Item" form)
// categories -> vendor ra je category toiri korbe (dropdown + tabs)
let menuCollection;
let categoryCollection;

// ============ NEW: Order collection ============
// Customer je order korbe (pizza details page theke), eta sei order gulor list.
// status: "pending" -> vendor accept/reject korbe -> "accepted" / "rejected"
let orderCollection;

// ডাটাবেস কানেকশন ফাংশন
async function connectToMongoDB() {
  try {
    if (!groupCollection) {
      await client.connect();
      console.log("You successfully connected to MongoDB!");
      const db = client.db("pizzahub");
      groupCollection = db.collection("groups");

      // ============ NEW: menu + category collection o init ============
      menuCollection = db.collection("menuItems");
      categoryCollection = db.collection("categories");
      orderCollection = db.collection("orders");
    }
    return groupCollection;
  } catch (err) {
    console.error("MongoDB Connection Error:", err);
    throw err;
  }
}

// একটি মিডলওয়্যার যা প্রতিটি রিকোয়েস্টের আগে ডাটাবেস কানেক্টেড কিনা নিশ্চিত করে
app.use(async (req, res, next) => {
  try {
    await connectToMongoDB();
    next();
  } catch (error) {
    res.status(500).json({ error: "Database connection failed" });
  }
});

//jwt middleware
const verifyToken = async (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res.status(401).send({ msg: "Unauthorized!" });
  }

  const token = authHeader.split(" ")[1];

  if (!token) {
    return res.status(401).send({ msg: "Unauthorized!" });
  }

  const JWKS = createRemoteJWKSet(
    new URL(`${process.env.CLIENT_URL}/api/auth/jwks`),
  );

  try {
    const { payload } = await jwtVerify(token, JWKS);

    // CHANGED: ekhon req.user e token er info (email/role) store hocche —
    // delete/owner-check er jonno lagbe (kaj korbe ageo, kono bhangbe na)
    req.user = payload;

    next();
  } catch (error) {
    return res.status(500).send({ msg: "Server Error!" });
  }
};

// ---------------- Admin Middleware ----------------

const verifyAdmin = async (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res.status(401).send({ msg: "Unauthorized!" });
  }

  const token = authHeader.split(" ")[1];

  if (!token) {
    return res.status(401).send({ msg: "Unauthorized!" });
  }

  const JWKS = createRemoteJWKSet(
    new URL(`${process.env.CLIENT_URL}/api/auth/jwks`),
  );

  try {
    const { payload } = await jwtVerify(token, JWKS);

    // শুধুমাত্র admin রোল থাকলে অনুমতি
    if (payload.role !== "admin") {
      return res.status(403).send({
        msg: "আপনি অ্যাডমিন নন! এই কাজটি করার অনুমতি আপনার নেই।",
      });
    }

    req.user = payload;
    next();
  } catch (error) {
    return res.status(500).send({ msg: "Server Error!" });
  }
};

// ---------------- সব রাউটগুলো এখানে থাকবে ----------------
app.get("/", (req, res) => {
  res.send("Hello World from PH..");
});

app.post("/groups", verifyToken, verifyAdmin, async (req, res) => {
  const data = req.body;
  const result = await groupCollection.insertOne(data);
  res.send(result);
});

app.get("/groups", async (req, res) => {
  try {
    const groups = await groupCollection
      .find()
      .sort({ createdAt: -1 })
      .toArray();
    res.send(groups);
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to fetch groups", error: err.message });
  }
});

app.get("/groups/:id", verifyToken, async (req, res) => {
  try {
    const group = await groupCollection.findOne({
      _id: new ObjectId(req.params.id),
    });
    if (!group) return res.status(404).send({ message: "Group not found" });
    res.send(group);
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to fetch group", error: err.message });
  }
});

app.get("/my-groups/:email", async (req, res) => {
  try {
    const groups = await groupCollection
      .find({ userEmail: req.params.email })
      .sort({ createdAt: -1 })
      .toArray();
    res.send(groups);
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to fetch groups", error: err.message });
  }
});

app.put("/groups/:id", async (req, res) => {
  try {
    const result = await groupCollection.updateOne(
      { _id: new ObjectId(req.params.id) },
      { $set: req.body },
    );
    res.send(result);
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to update group", error: err.message });
  }
});

app.delete("/groups/:id", async (req, res) => {
  try {
    const result = await groupCollection.deleteOne({
      _id: new ObjectId(req.params.id),
    });
    res.send(result);
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to delete group", error: err.message });
  }
});

app.post("/groups/:id/join", async (req, res) => {
  try {
    const { email } = req.body;
    const groupId = req.params.id;

    if (!email) return res.status(400).send({ message: "Email is required" });

    const group = await groupCollection.findOne({ _id: new ObjectId(groupId) });
    if (!group) return res.status(404).send({ message: "Group not found" });

    if (group.userEmail === email) {
      return res
        .status(400)
        .send({ message: "You are the creator of this group" });
    }

    if (group.members && group.members.includes(email)) {
      return res
        .status(400)
        .send({ message: "You have already joined this group" });
    }

    const result = await groupCollection.updateOne(
      { _id: new ObjectId(groupId) },
      { $addToSet: { members: email } },
    );

    res.send({ success: true, message: "Joined successfully", result });
  } catch (err) {
    res.status(500).send({ message: "Failed to join", error: err.message });
  }
});

app.get("/joined-groups/:email", async (req, res) => {
  try {
    const groups = await groupCollection
      .find({ members: req.params.email })
      .sort({ createdAt: -1 })
      .toArray();
    res.send(groups);
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to fetch joined groups", error: err.message });
  }
});

// ==================================================================
// ============ NEW: MENU ITEM (PIZZA) + CATEGORY API ===============
// NOTE: approval / conditional system ekhono add kora hoyni —
//       vendor jeta submit korbe shetai directly shob customer er kache chole jabe.
// ==================================================================

// ---------- GET /categories : "Add Menu Item" form er dropdown + menu page er tabs ----------
// (item er category + alada category collection — dui jayga thekei asbe, duplicate bad)
app.get("/categories", async (req, res) => {
  try {
    const items = await menuCollection.find().toArray();
    const savedCategories = await categoryCollection.find().toArray();

    const allNames = [
      ...items.map((i) => i.category),
      ...savedCategories.map((c) => c.name),
    ];

    // Duplicate remove (case-insensitive) + sort
    const seen = new Set();
    const unique = [];
    for (const name of allNames) {
      if (!name) continue;
      const key = name.trim().toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        unique.push(name.trim());
      }
    }

    res.send(unique.sort());
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to fetch categories", error: err.message });
  }
});

// ---------- POST /categories : vendor notun category toiri korbe ----------
app.post("/categories", verifyToken, async (req, res) => {
  try {
    const name = (req.body.name || "").trim();
    if (!name) return res.status(400).send({ message: "Name is required" });

    // Age theke ache kina check (boro-choto letter er difference na)
    const exists = await categoryCollection.findOne({
      name: {
        $regex: `^${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`,
        $options: "i",
      },
    });

    if (exists) {
      return res.send({ success: true, exists: true, name: exists.name });
    }

    const result = await categoryCollection.insertOne({
      name,
      createdAt: new Date(),
    });

    res.send({ success: true, exists: false, name, result });
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to add category", error: err.message });
  }
});

// ---------- POST /menu-items : vendor notun pizza item add korbe (login lagbe) ----------
app.post("/menu-items", verifyToken, async (req, res) => {
  try {
    const { name, category, price } = req.body;

    // Basic validation
    if (!name || !category || price === undefined || price === "") {
      return res
        .status(400)
        .send({ message: "Name, category and price are required" });
    }

    const newItem = {
      ...req.body,
      price: Number(price),
      // ============ APPROVAL METHOD (future use er jonno ready) ============
      // Ekhon approval system NA, tai shob item auto "approved" — tai menu te
      // turonto dekha jabe. Jokhon admin approval add korbe, ekhane default
      // "pending" kore dile hobe ar menu list e status onujayi filter korte hobe.
      status: req.body.status || "approved",
      createdAt: new Date(),
    };

    const result = await menuCollection.insertOne(newItem);

    res.send({
      success: true,
      result,
      item: { ...newItem, _id: result.insertedId },
    });
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to add menu item", error: err.message });
  }
});

// ---------- GET /menu-items/vendor/:email : nijer shob item (vendor dashboard) ----------
// (ETA AGEBAR /menu-items/:id er AGE define korte hobe, na hole "vendor" ke id dhore nebe)
app.get("/menu-items/vendor/:email", verifyToken, async (req, res) => {
  try {
    const items = await menuCollection
      .find({ vendorEmail: req.params.email })
      .sort({ createdAt: -1 })
      .toArray();
    res.send(items);
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to fetch vendor items", error: err.message });
  }
});

// ---------- GET /menu-items : main site er menu listing page (public, token lagbe na) ----------
app.get("/menu-items", async (req, res) => {
  try {
    const items = await menuCollection.find().sort({ createdAt: -1 }).toArray();
    res.send(items);
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to fetch menu items", error: err.message });
  }
});

// ---------- GET /menu-items/:id : pizza details page (public) ----------
app.get("/menu-items/:id", async (req, res) => {
  try {
    const item = await menuCollection.findOne({
      _id: new ObjectId(req.params.id),
    });
    if (!item) return res.status(404).send({ message: "Menu item not found" });
    res.send(item);
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to fetch menu item", error: err.message });
  }
});

// ---------- DELETE /menu-items/:id : vendor nijer item delete korbe ----------
// (My Menu Items page er "Delete" button ei API call kore)
app.delete("/menu-items/:id", verifyToken, async (req, res) => {
  try {
    const item = await menuCollection.findOne({
      _id: new ObjectId(req.params.id),
    });
    if (!item) return res.status(404).send({ message: "Menu item not found" });

    // OWNER CHECK: shudhu nijer item delete korte parbe
    if (item.vendorEmail && item.vendorEmail !== req.user?.email) {
      return res
        .status(403)
        .send({ message: "You can only delete your own menu items" });
    }

    const result = await menuCollection.deleteOne({
      _id: new ObjectId(req.params.id),
    });

    res.send({ success: true, result });
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to delete menu item", error: err.message });
  }
});

// ==================================================================
// ============ NEW: ORDER API (customer order -> vendor accept) =====
// ==================================================================

// ---------- POST /orders : customer pizza details theke order korbe ----------
app.post("/orders", verifyToken, async (req, res) => {
  try {
    const { itemId, itemName, price, quantity, customerEmail, vendorEmail } =
      req.body;

    // Basic validation
    if (!itemId || !itemName || !customerEmail) {
      return res
        .status(400)
        .send({ message: "Item and customer info are required" });
    }

    // Quantity ar total hisab (easy math)
    const qty = Math.max(1, Number(quantity) || 1);
    const unitPrice = Number(price) || 0;

    const newOrder = {
      itemId,
      itemName,
      itemImage: req.body.itemImage || "",
      price: unitPrice,
      quantity: qty,
      total: unitPrice * qty,
      customerEmail,
      customerName: req.body.customerName || "",
      vendorEmail: vendorEmail || "",
      // Shurur status "pending" — vendor accept/reject korbe
      status: "pending",
      createdAt: new Date(),
    };

    const result = await orderCollection.insertOne(newOrder);

    res.send({
      success: true,
      result,
      order: { ...newOrder, _id: result.insertedId },
    });
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to place order", error: err.message });
  }
});

// ---------- GET /orders/customer/:email : customer nijer order (My Orders page) ----------
app.get("/orders/customer/:email", verifyToken, async (req, res) => {
  try {
    const orders = await orderCollection
      .find({ customerEmail: req.params.email })
      .sort({ createdAt: -1 })
      .toArray();
    res.send(orders);
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to fetch orders", error: err.message });
  }
});

// ---------- GET /orders/vendor/:email : vendor er sathe jukto order (Customer Orders page) ----------
app.get("/orders/vendor/:email", verifyToken, async (req, res) => {
  try {
    const orders = await orderCollection
      .find({ vendorEmail: req.params.email })
      .sort({ createdAt: -1 })
      .toArray();
    res.send(orders);
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to fetch orders", error: err.message });
  }
});

// ---------- PUT /orders/:id : vendor order er status badolbe (accept/reject) ----------
app.put("/orders/:id", verifyToken, async (req, res) => {
  try {
    const { status } = req.body;

    if (!["pending", "accepted", "rejected"].includes(status)) {
      return res.status(400).send({ message: "Invalid status" });
    }

    const order = await orderCollection.findOne({
      _id: new ObjectId(req.params.id),
    });
    if (!order) return res.status(404).send({ message: "Order not found" });

    // OWNER CHECK: shudhu nije er order er status badolte parbe
    if (order.vendorEmail && order.vendorEmail !== req.user?.email) {
      return res
        .status(403)
        .send({ message: "You can only update orders of your own items" });
    }

    const result = await orderCollection.updateOne(
      { _id: new ObjectId(req.params.id) },
      { $set: { status } },
    );

    res.send({ success: true, result });
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to update order", error: err.message });
  }
});

// ---------- GET /admin/stats : admin overview er dynamic numbers ----------
// (users collection er naam better-auth "user" — pizzahub db te)
app.get("/admin/stats", verifyAdmin, async (req, res) => {
  try {
    const userCollection = client.db("pizzahub").collection("user");

    const [totalUsers, totalVendors, totalCustomers, totalItems, pendingItems] =
      await Promise.all([
        userCollection.countDocuments(),
        userCollection.countDocuments({ role: "vendor" }),
        userCollection.countDocuments({ role: "customer" }),
        menuCollection.countDocuments(),
        menuCollection.countDocuments({ status: "pending" }),
      ]);

    res.send({
      totalUsers,
      totalVendors,
      totalCustomers,
      totalItems,
      pendingItems,
      // Subscription payment system ekhono nei — tai always 0 (comment: pore transactions collection add korle ei number ta ber korte hobe)
      totalTransactions: 0,
    });
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to fetch stats", error: err.message });
  }
});

// ---------------- Vercel এর জন্য এক্সপোর্ট ----------------
// লোকাল মেশিনে চালানোর জন্য app.listen, তবে Vercel-এ এটি স্কিপ হবে
if (process.env.NODE_ENV !== "production") {
  app.listen(port, () => {
    console.log(`amar server chole ${port}`);
  });
}

// Vercel-কে সার্ভার রিকোয়েস্ট হ্যান্ডেল করার জন্য app এক্সপোর্ট করা আবশ্যক
export default app;
