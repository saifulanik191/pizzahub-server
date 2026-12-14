import express from "express";
import "dotenv/config";
import { MongoClient, ObjectId } from "mongodb";
import cors from "cors";
import { createRemoteJWKSet, jwtVerify } from "jose";
import Stripe from "stripe";

const app = express();

// ============ CORS ============
// Production e shudhu Next.js CLIENT_URL theke allow — local development e
// localhost:3000 kaj korbe. CLIENT_URL set na thakle (purano setup) shob
// origin allow kore fell, jeno live site e kono CORS error na ashe.
const allowedOrigins = [
  process.env.CLIENT_URL,
  "http://localhost:3000",
  "http://127.0.0.1:3000",
].filter(Boolean);

const restrictCors = !process.env.CLIENT_URL;

app.use(
  cors({
    origin: (origin, callback) => {
      // Server-to-server / curl (origin header na thakle) always allow
      if (!origin || restrictCors || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      // Origin match na korle CORS header na deya — browser nijei block korbe
      return callback(null, false);
    },
  }),
);

// rawBody lockhe rakhte hobe — Stripe webhook er signature verify
// korar jonno exact bytes lagbe, tai JSON parse er sathe sathe buffer ta save.
app.use(
  express.json({
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    },
  }),
);

const port = process.env.PORT || 8000;

// ============ STRIPE INSTANCE (Step 13) ============
// Secret key shudhu backend .env e thake — client e kokhono jabe na.
// Key set na thakle server normal chole, payment route e clear error dey.
const stripe = process.env.STRIPE_SECRET_KEY
  ? new Stripe(process.env.STRIPE_SECRET_KEY)
  : null;

const FREE_ACTIVE_ITEM_LIMIT = 3;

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

// ============ PAYMENT COLLECTIONS ============
// transactions -> Stripe checkout er payment record (admin read-only)
// user         -> better-auth er user collection (premium flag ekhane thake)
let transactionCollection;
let userCollection;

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

      // ============ PAYMENT collections ============
      transactionCollection = db.collection("transactions");
      userCollection = db.collection("user"); // better-auth er user collection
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
// Challenge requirement: protected routes must reject invalid or expired
// tokens with 401 (age 500 ashto — ekhon 401).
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
    // Invalid / expired / bad-signature token -> 401 (NOT 500)
    return res
      .status(401)
      .send({ msg: "Unauthorized! Invalid or expired token." });
  }
};

// ---------------- Role Middleware ----------------
// Server-side role verification: verifyRole("admin"),
// verifyRole("vendor") etc. Client er dawa role kabohoi trust kora hoy na.
const verifyRole =
  (...roles) =>
  async (req, res, next) => {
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

      if (!roles.includes(payload.role)) {
        return res.status(403).send({
          msg: "Forbidden! You don't have permission to perform this action.",
        });
      }

      req.user = payload;
      next();
    } catch (error) {
      return res
        .status(401)
        .send({ msg: "Unauthorized! Invalid or expired token." });
    }
  };

// ---------------- Admin Middleware ----------------
const verifyAdmin = verifyRole("admin");

// Optional token verify — public route jekhane owner/admin hole extra
// data dekha jay (jemon pending item er details). Token na thakle null.
const getVerifiedUser = async (req) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) return null;

  const token = authHeader.split(" ")[1];
  if (!token) return null;

  try {
    const JWKS = createRemoteJWKSet(
      new URL(`${process.env.CLIENT_URL}/api/auth/jwks`),
    );
    const { payload } = await jwtVerify(token, JWKS);
    return payload;
  } catch {
    return null;
  }
};

// Regex e special char escape (search/filter injection protection)
const escapeRegex = (value = "") =>
  String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// ---------------- সব রাউটগুলো এখানে থাকবে ----------------

// ============ PAYMENT HELPERS ============
// JWT payload e user er id "sub" claim e thake (better-auth jwt plugin).
const getUserIdFromToken = (reqUser) => reqUser?.sub || reqUser?.id || "";

// Stripe key na thakle 500, kintu pura server crash hobe na.
const requireStripe = (res) => {
  if (!stripe) {
    res.status(500).send({
      message:
        "Stripe is not configured. Add STRIPE_SECRET_KEY to the backend .env file.",
    });
    return false;
  }
  return true;
};

// Token theke user document ber kore (premium flag DB-i theke nite hobe,
// JWT claim stale hoye thakte pare).
const findUserByToken = async (reqUser) => {
  const userId = getUserIdFromToken(reqUser);

  if (userId && ObjectId.isValid(userId)) {
    const byId = await userCollection.findOne({ _id: new ObjectId(userId) });
    if (byId) return byId;
  }

  if (reqUser?.email) {
    return await userCollection.findOne({ email: reqUser.email });
  }

  return null;
};

// User er premium flag on/off kore (webhook + verify duitai ei helper use kore)
const setPremiumStatus = async (userId, premium, extra = {}) => {
  if (!userId || !ObjectId.isValid(userId)) return null;

  return await userCollection.updateOne(
    { _id: new ObjectId(userId) },
    {
      $set: {
        premium,
        plan: premium ? "premium" : "free",
        updatedAt: new Date(),
        ...extra,
      },
    },
  );
};

// Transaction upsert — ekta checkout session onekbar verify/ webhook
// asleo duplicate record hobe na (sessionId unique key hisebe).
const saveTransaction = async (record) => {
  const now = new Date();

  return await transactionCollection.updateOne(
    { sessionId: record.sessionId },
    {
      $set: { ...record, updatedAt: now },
      $setOnInsert: { createdAt: now },
    },
    { upsert: true },
  );
};

// Stripe Checkout Session theke transaction + premium activation
// (duti jayga theke call hoy: /payments/verify ar webhook).
const fulfillCheckoutSession = async (session, verifiedVia) => {
  const paymentIntent = session.payment_intent;
  const subscription = session.subscription;
  const userId = session.metadata?.userId;

  // Vendor info user collection theke (admin transactions table e dekhabe)
  const userDoc =
    userId && ObjectId.isValid(userId)
      ? await userCollection.findOne({ _id: new ObjectId(userId) })
      : null;

  const record = {
    sessionId: session.id,
    paymentIntentId:
      typeof paymentIntent === "string" ? paymentIntent : paymentIntent?.id || "",
    subscriptionId:
      typeof subscription === "string" ? subscription : subscription?.id || "",
    stripeCustomerId:
      typeof session.customer === "string"
        ? session.customer
        : session.customer?.id || "",
    userId: userId || "",
    // Vendor info (admin transactions table e dekhabe)
    vendorEmail:
      session.customer_details?.email ||
      session.customer_email ||
      userDoc?.email ||
      "",
    vendorName: userDoc?.name || "",
    // Plan + amount info
    plan: "premium",
    planLabel: "The Full Oven (Premium)",
    amount: session.amount_total ?? 0,
    currency: session.currency || "usd",
    paymentStatus: session.payment_status, // paid / unpaid / no_payment_required
    sessionStatus: session.status, // complete / open / expired
    status: session.payment_status === "paid" ? "succeeded" : "failed",
    integrationIdentifier: session.integration_identifier || "",
    verifiedVia,
  };

  await saveTransaction(record);

  // ============ USER COLLECTION: PREMIUM UPDATE ============
  if (userId) {
    await setPremiumStatus(userId, true, {
      premiumSince: new Date(),
      subscriptionId: record.subscriptionId,
      stripeCustomerId: record.stripeCustomerId,
      vendorEmail: record.vendorEmail,
    });
  }

  return record;
};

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

app.get("/my-groups/:email", verifyToken, async (req, res) => {
  try {
    // Ownership: shudhu nijer groups
    if (req.params.email !== req.user?.email && req.user?.role !== "admin") {
      return res.status(403).send({ message: "You can only view your own groups." });
    }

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

app.put("/groups/:id", verifyToken, async (req, res) => {
  try {
    const group = await groupCollection.findOne({
      _id: new ObjectId(req.params.id),
    });
    if (!group) return res.status(404).send({ message: "Group not found" });

    // OWNER CHECK: shudhu nijer group (ba admin) update
    if (
      req.user?.role !== "admin" &&
      group.userEmail !== req.user?.email
    ) {
      return res.status(403).send({ message: "You can only update your own groups" });
    }

    // Field whitelist — client jeta pathabe shudhu oi gulo
    const updates = {};
    if (req.body.title !== undefined) updates.title = req.body.title;
    if (req.body.description !== undefined)
      updates.description = req.body.description;

    const result = await groupCollection.updateOne(
      { _id: new ObjectId(req.params.id) },
      { $set: updates },
    );
    res.send(result);
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to update group", error: err.message });
  }
});

app.delete("/groups/:id", verifyToken, async (req, res) => {
  try {
    const group = await groupCollection.findOne({
      _id: new ObjectId(req.params.id),
    });
    if (!group) return res.status(404).send({ message: "Group not found" });

    // OWNER CHECK: shudhu nijer group (ba admin) delete
    if (
      req.user?.role !== "admin" &&
      group.userEmail !== req.user?.email
    ) {
      return res.status(403).send({ message: "You can only delete your own groups" });
    }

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

app.post("/groups/:id/join", verifyToken, async (req, res) => {
  try {
    // Email TOKEN theke — client body theke na (spoof protection)
    const email = req.user?.email;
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

app.get("/joined-groups/:email", verifyToken, async (req, res) => {
  try {
    // Ownership: shudhu nijer joined groups
    if (req.params.email !== req.user?.email && req.user?.role !== "admin") {
      return res.status(403).send({ message: "You can only view your own groups." });
    }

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

    // ============ OWNERSHIP: nijer dokaner item-i add korte parbe ============
    const bodyVendorEmail = (req.body.vendorEmail || "").trim();
    const vendorEmail = req.user?.email || bodyVendorEmail;

    if (
      bodyVendorEmail &&
      req.user?.email &&
      bodyVendorEmail !== req.user.email
    ) {
      return res
        .status(403)
        .send({ message: "You can only add items to your own store." });
    }

    // ============ PREMIUM GATE: Free plan max 3 active item ============
    // Premium flag user collection (DB) theke check — JWT claim stale hote pare.
    const vendorUser = await findUserByToken(req.user);
    const isPremium = vendorUser?.premium === true;

    if (!isPremium) {
      const existingItems = await menuCollection
        .find({ vendorEmail })
        .toArray();

      const activeCount = existingItems.filter(
        (item) => (item.status || "approved") === "approved",
      ).length;

      if (activeCount >= FREE_ACTIVE_ITEM_LIMIT) {
        return res.status(403).send({
          code: "PREMIUM_REQUIRED",
          message: `Free plan allows up to ${FREE_ACTIVE_ITEM_LIMIT} active menu items. Upgrade to Premium to publish more.`,
        });
      }
    }

    // ============ APPROVAL WORKFLOW ============
    // Notun item SHUDHU "pending" — admin Manage Menu Items theke
    // approve/reject korbe. Client theke status pathano HOY NA (na hole
    // vendor nijei approve korte parbe — security hole).
    const newItem = {
      name: String(name).trim(),
      category: String(category).trim(),
      description: String(req.body.description || "").trim(),
      price: Number(price),
      location: String(req.body.location || "").trim(),
      imageUrl: typeof req.body.imageUrl === "string" ? req.body.imageUrl : "",
      images: Array.isArray(req.body.images)
        ? req.body.images.filter((u) => typeof u === "string")
        : [],
      vendorEmail,
      vendorName:
        req.body.vendorName || vendorUser?.name || req.user?.name || "",
      // users ref (database design: menuItems.vendorId -> users)
      vendorId: getUserIdFromToken(req.user),
      status: "pending",
      createdAt: new Date(),
    };

    const result = await menuCollection.insertOne(newItem);

    res.send({
      success: true,
      message: "Menu item submitted for admin approval.",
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
// Ownership: shudhu nijer item dekhbe (admin chahle dekhte pare).
app.get("/menu-items/vendor/:email", verifyToken, async (req, res) => {
  try {
    if (
      req.params.email !== req.user?.email &&
      req.user?.role !== "admin"
    ) {
      return res
        .status(403)
        .send({ message: "You can only view your own menu items." });
    }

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
// Advanced search + sorting (challenge requirement) — query params:
//   ?search=name&category=X&location=Y&sort=price&order=asc|desc
// Public listing e SHUDHU approved (active) item dekhabe — pending/
// rejected/inactive item customer er kache jabe na.
app.get("/menu-items", async (req, res) => {
  try {
    const { search, category, location, sort, order } = req.query;

    // approved OR status nei (legacy item) — dutoi public
    const filter = { status: { $in: ["approved", null, ""] } };

    if (category) {
      filter.category = { $regex: `^${escapeRegex(category)}$`, $options: "i" };
    }

    if (location) {
      filter.location = { $regex: escapeRegex(location), $options: "i" };
    }

    if (search) {
      // Advanced search: name OR description e match
      const rx = { $regex: escapeRegex(search), $options: "i" };
      filter.$or = [{ name: rx }, { description: rx }];
    }

    let cursor = menuCollection.find(filter);

    if (sort === "price") {
      cursor = cursor.sort({ price: order === "desc" ? -1 : 1 });
    } else if (sort === "name") {
      cursor = cursor.sort({ name: order === "desc" ? -1 : 1 });
    } else {
      cursor = cursor.sort({ createdAt: -1 });
    }

    const items = await cursor.toArray();
    res.send(items);
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to fetch menu items", error: err.message });
  }
});

// ---------- GET /menu-items/:id : pizza details page (public) ----------
// Only approved + active item er details public. Pending/rejected/inactive
// item direct URL e 404 (owner/admin hole dekhhte parbe).
app.get("/menu-items/:id", async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(404).send({ message: "Menu item not found" });
    }

    const item = await menuCollection.findOne({
      _id: new ObjectId(req.params.id),
    });
    if (!item) return res.status(404).send({ message: "Menu item not found" });

    const isPubliclyVisible =
      item.status === "approved" || item.status == null || item.status === "";

    if (!isPubliclyVisible) {
      const viewer = await getVerifiedUser(req);
      const isOwner = viewer?.email && viewer.email === item.vendorEmail;
      const isAdmin = viewer?.role === "admin";

      if (!isOwner && !isAdmin) {
        return res.status(404).send({ message: "Menu item not found" });
      }
    }

    res.send(item);
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to fetch menu item", error: err.message });
  }
});

// ---------- PUT /menu-items/:id : vendor nijer item update / availability manage ----------
// Fields whitelist + status shudhu approved<->inactive (availability).
// Admin o edit korte parbe (manage menu items).
app.put("/menu-items/:id", verifyToken, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(404).send({ message: "Menu item not found" });
    }

    const item = await menuCollection.findOne({
      _id: new ObjectId(req.params.id),
    });
    if (!item) return res.status(404).send({ message: "Menu item not found" });

    const isAdmin = req.user?.role === "admin";

    // OWNER CHECK: shudhu nijer item (ba admin) update korte parbe
    if (!isAdmin && item.vendorEmail !== req.user?.email) {
      return res
        .status(403)
        .send({ message: "You can only update your own menu items" });
    }

    const updates = {};

    // ---- Field whitelist (client jeta pathabe shudhu oi gulo) ----
    if (req.body.name !== undefined) {
      const name = String(req.body.name).trim();
      if (!name) return res.status(400).send({ message: "Name can't be empty" });
      updates.name = name;
    }
    if (req.body.category !== undefined) {
      const category = String(req.body.category).trim();
      if (!category)
        return res.status(400).send({ message: "Category can't be empty" });
      updates.category = category;
    }
    if (req.body.description !== undefined) {
      updates.description = String(req.body.description).trim();
    }
    if (req.body.price !== undefined) {
      const price = Number(req.body.price);
      if (!(price > 0))
        return res.status(400).send({ message: "Price must be greater than 0" });
      updates.price = price;
    }
    if (req.body.location !== undefined) {
      updates.location = String(req.body.location).trim();
    }
    if (req.body.imageUrl !== undefined) {
      updates.imageUrl = String(req.body.imageUrl);
    }
    if (Array.isArray(req.body.images)) {
      updates.images = req.body.images.filter((u) => typeof u === "string");
    }

    // ---- Availability toggle: approved <-> inactive ----
    // (pending/rejected item er status vendor nijei badolte parbe NA —
    //  sheta admin er kaj.)
    if (req.body.status !== undefined) {
      const next = req.body.status;

      if (!["approved", "inactive"].includes(next)) {
        return res.status(400).send({
          message: "Status can only be toggled between approved and inactive",
        });
      }

      if (!["approved", "inactive"].includes(item.status || "approved")) {
        return res.status(409).send({
          message:
            "Only published items can be paused. Wait for admin approval first.",
        });
      }

      // Reactivate korle o Free plan er 3-item limit lagbe
      if (next === "approved" && (item.status || "approved") === "inactive") {
        const vendorUser = await findUserByToken(req.user);
        const isPremium = vendorUser?.premium === true;

        if (!isPremium) {
          const others = await menuCollection
            .find({ vendorEmail: item.vendorEmail })
            .toArray();
          const activeCount = others.filter(
            (row) =>
              (row.status || "approved") === "approved" &&
              String(row._id) !== String(item._id),
          ).length;

          if (activeCount >= FREE_ACTIVE_ITEM_LIMIT) {
            return res.status(403).send({
              code: "PREMIUM_REQUIRED",
              message: `Free plan allows up to ${FREE_ACTIVE_ITEM_LIMIT} active menu items. Upgrade to Premium to publish more.`,
            });
          }
        }
      }

      updates.status = next;
    }

    if (Object.keys(updates).length === 0) {
      return res.status(400).send({ message: "No valid fields to update" });
    }

    updates.updatedAt = new Date();

    const result = await menuCollection.updateOne(
      { _id: new ObjectId(req.params.id) },
      { $set: updates },
    );

    res.send({ success: true, result, updated: updates });
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to update menu item", error: err.message });
  }
});

// ---------- DELETE /menu-items/:id : vendor nijer item delete korbe ----------
// (My Menu Items page er "Delete" button ei API call kore)
app.delete("/menu-items/:id", verifyToken, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(404).send({ message: "Menu item not found" });
    }

    const item = await menuCollection.findOne({
      _id: new ObjectId(req.params.id),
    });
    if (!item) return res.status(404).send({ message: "Menu item not found" });

    // OWNER CHECK (strict): shudhu nijer item, ba admin delete korte parbe.
    // (Age "vendorEmail thakle check" chilo — empty vendorEmail holeo
    //  keu delete korte parto. Ekhon sobar sathe match lagbe.)
    const isAdmin = req.user?.role === "admin";
    if (!isAdmin && item.vendorEmail !== req.user?.email) {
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
// ============ ADMIN: MANAGE USERS + MANAGE MENU ITEMS =============
// ==================================================================

// ---------- GET /admin/users : shob user list (search + role filter) ----------
// Query: ?search=name|email&role=vendor|customer|admin
// NOTE: user collection e password thake NA (password "account" collection e),
// tai safe pathabe. Block/unblock optional — tai ekhono nei.
app.get("/admin/users", verifyAdmin, async (req, res) => {
  try {
    const { search, role } = req.query;
    const filter = {};

    if (role && ["vendor", "customer", "admin"].includes(role)) {
      filter.role = role;
    }

    if (search) {
      const rx = { $regex: escapeRegex(search), $options: "i" };
      filter.$or = [{ name: rx }, { email: rx }];
    }

    const users = await userCollection
      .find(filter)
      .sort({ createdAt: -1 })
      .toArray();

    res.send(
      users.map((u) => ({
        id: String(u._id),
        name: u.name || "",
        email: u.email || "",
        image: u.image || "",
        role: u.role || "customer",
        premium: u.premium === true,
        emailVerified: u.emailVerified === true,
        createdAt: u.createdAt || null,
      })),
    );
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to fetch users", error: err.message });
  }
});

// ---------- GET /admin/menu-items : shob item (pending/approved/rejected) ----------
// Query: ?search=&status=&category=
app.get("/admin/menu-items", verifyAdmin, async (req, res) => {
  try {
    const { search, status, category } = req.query;
    const filter = {};

    if (status && ["pending", "approved", "rejected", "inactive"].includes(status)) {
      filter.status = status;
    }

    if (category) {
      filter.category = { $regex: `^${escapeRegex(category)}$`, $options: "i" };
    }

    if (search) {
      const rx = { $regex: escapeRegex(search), $options: "i" };
      filter.$or = [{ name: rx }, { vendorName: rx }, { vendorEmail: rx }];
    }

    const items = await menuCollection
      .find(filter)
      .sort({ createdAt: -1 })
      .toArray();

    res.send(items);
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to fetch menu items", error: err.message });
  }
});

// ---------- PATCH /admin/menu-items/:id/status : approve / reject / change status ----------
// Admin er kaj: pending review kore approve/reject, published item er
// status badola (na), inappropriate item inactive kora.
app.patch("/admin/menu-items/:id/status", verifyAdmin, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(404).send({ message: "Menu item not found" });
    }

    const { status } = req.body;

    if (!["pending", "approved", "rejected", "inactive"].includes(status)) {
      return res.status(400).send({ message: "Invalid status" });
    }

    const result = await menuCollection.updateOne(
      { _id: new ObjectId(req.params.id) },
      { $set: { status, updatedAt: new Date(), reviewedAt: new Date() } },
    );

    if (result.matchedCount === 0) {
      return res.status(404).send({ message: "Menu item not found" });
    }

    res.send({ success: true, status, result });
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to update status", error: err.message });
  }
});

// ---------- DELETE /admin/menu-items/:id : inappropriate item delete (admin) ----------
app.delete("/admin/menu-items/:id", verifyAdmin, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(404).send({ message: "Menu item not found" });
    }

    const result = await menuCollection.deleteOne({
      _id: new ObjectId(req.params.id),
    });

    if (result.deletedCount === 0) {
      return res.status(404).send({ message: "Menu item not found" });
    }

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
// Doc requirements:
//  - Fields: Delivery Date, Delivery Address, Additional Message (detected:
//    customer, vendor, item server-side theke — client dawa trust kora hoy na)
//  - Default status "pending"
//  - Vendor nijer item order korte parbe NA, admin order dite parbe NA
//  - Duplicate active order (same item + delivery date) rokhte hobe
app.post("/orders", verifyToken, async (req, res) => {
  try {
    const { itemId, quantity, deliveryDate, deliveryAddress, message } =
      req.body;

    // ---- Basic validation ----
    if (!itemId || !ObjectId.isValid(itemId)) {
      return res.status(400).send({ message: "A valid item is required" });
    }

    if (!deliveryDate) {
      return res.status(400).send({ message: "Delivery date is required" });
    }

    if (!deliveryAddress || !String(deliveryAddress).trim()) {
      return res.status(400).send({ message: "Delivery address is required" });
    }

    // Date validate + normalize ("YYYY-MM-DD" — duplicate check stable thake)
    const dateObj = new Date(deliveryDate);
    if (Number.isNaN(dateObj.getTime())) {
      return res.status(400).send({ message: "Invalid delivery date" });
    }

    const today = new Date();
    today.setHours(0, 0, 0, 0);
    if (dateObj < today) {
      return res
        .status(400)
        .send({ message: "Delivery date can't be in the past" });
    }
    const normalizedDate = dateObj.toISOString().slice(0, 10);

    // ---- Role rules ----
    // Admin customer order dite parbe NA
    if (req.user?.role === "admin") {
      return res
        .status(403)
        .send({ message: "Admins can't place customer orders." });
    }

    // ---- Item must exist + approved + active ----
    const item = await menuCollection.findOne({ _id: new ObjectId(itemId) });
    if (!item || (item.status && item.status !== "approved")) {
      return res
        .status(404)
        .send({ message: "Item not found or not available for ordering" });
    }

    // Vendor nijer item order korte parbe NA
    if (req.user?.email && item.vendorEmail === req.user.email) {
      return res
        .status(403)
        .send({ message: "You can't order your own menu item." });
    }

    // ---- Duplicate active order: same customer + item + delivery date ----
    const duplicate = await orderCollection.findOne({
      itemId: String(itemId),
      customerEmail: req.user?.email,
      deliveryDate: normalizedDate,
      status: { $in: ["pending", "accepted"] },
    });

    if (duplicate) {
      return res.status(409).send({
        message:
          "You already have an active order for this item on that delivery date.",
      });
    }

    // Quantity ar total — price SERVER theke (client er dawa na)
    const qty = Math.max(1, Number(quantity) || 1);
    const unitPrice = Number(item.price) || 0;

    const newOrder = {
      itemId: String(itemId),
      itemName: item.name,
      itemImage: item.imageUrl || "",
      price: unitPrice,
      quantity: qty,
      total: unitPrice * qty,
      // users refs (database design onujayi)
      vendorId: item.vendorId || "",
      vendorEmail: item.vendorEmail || "",
      customerId: getUserIdFromToken(req.user),
      customerEmail: req.user?.email || "",
      customerName: req.user?.name || "",
      // Order form fields
      deliveryDate: normalizedDate,
      deliveryAddress: String(deliveryAddress).trim(),
      message: String(message || "").trim(),
      // Shurur status "pending" — vendor accept/reject korbe
      status: "pending",
      createdAt: new Date(),
    };

    const result = await orderCollection.insertOne(newOrder);

    res.send({
      success: true,
      message: "Order placed! The vendor will review it shortly.",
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
    // Ownership: shudhu nijer order dekhbe (admin chahle dekhte pare)
    if (
      req.params.email !== req.user?.email &&
      req.user?.role !== "admin"
    ) {
      return res
        .status(403)
        .send({ message: "You can only view your own orders." });
    }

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
    if (
      req.params.email !== req.user?.email &&
      req.user?.role !== "admin"
    ) {
      return res
        .status(403)
        .send({ message: "You can only view orders for your own store." });
    }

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
// Rules (doc): shudhu PENDING order accept/reject kora jay, ar sheta
// EKBAR — already decided order abar change kora jabe na.
app.put("/orders/:id", verifyToken, async (req, res) => {
  try {
    const { status } = req.body;

    // "pending"/"cancelled" ei route e pathano jabe na
    if (!["accepted", "rejected"].includes(status)) {
      return res.status(400).send({
        message: "Invalid status — only accepted or rejected allowed",
      });
    }

    if (!ObjectId.isValid(req.params.id)) {
      return res.status(404).send({ message: "Order not found" });
    }

    const order = await orderCollection.findOne({
      _id: new ObjectId(req.params.id),
    });
    if (!order) return res.status(404).send({ message: "Order not found" });

    // OWNER CHECK (strict): shudhu nijer store er order, ba admin
    const isAdmin = req.user?.role === "admin";
    if (!isAdmin && order.vendorEmail !== req.user?.email) {
      return res
        .status(403)
        .send({ message: "You can only update orders of your own items" });
    }

    // ONLY PENDING — already decided hole 409 (only once rule)
    if (order.status !== "pending") {
      return res.status(409).send({
        message: `Only pending orders can be updated — this order is already ${order.status}.`,
      });
    }

    // Atomic guard: ekshathe pending+update — double-click race rokte
    const result = await orderCollection.updateOne(
      { _id: new ObjectId(req.params.id), status: "pending" },
      { $set: { status, updatedAt: new Date(), decidedAt: new Date() } },
    );

    if (result.matchedCount === 0) {
      return res
        .status(409)
        .send({ message: "Order was already processed by someone else." });
    }

    res.send({ success: true, status, result });
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to update order", error: err.message });
  }
});

// ---------- POST /orders/:id/cancel : customer pending order cancel korbe ----------
// Rules: shudhu NIJER ar shudhu PENDING order cancel.
// (Accepted/Rejected/Cancelled already — cancel kora jabe na.)
app.post("/orders/:id/cancel", verifyToken, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(404).send({ message: "Order not found" });
    }

    const order = await orderCollection.findOne({
      _id: new ObjectId(req.params.id),
    });
    if (!order) return res.status(404).send({ message: "Order not found" });

    // OWNER CHECK: shudhu nijer order
    if (order.customerEmail !== req.user?.email) {
      return res
        .status(403)
        .send({ message: "You can only cancel your own orders." });
    }

    // Only pending cancel
    if (order.status !== "pending") {
      return res.status(409).send({
        message: `Only pending orders can be cancelled — this order is already ${order.status}.`,
      });
    }

    const result = await orderCollection.updateOne(
      { _id: new ObjectId(req.params.id), status: "pending" },
      { $set: { status: "cancelled", cancelledAt: new Date() } },
    );

    if (result.matchedCount === 0) {
      return res
        .status(409)
        .send({ message: "Order was already processed — can't cancel now." });
    }

    res.send({ success: true, status: "cancelled", result });
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to cancel order", error: err.message });
  }
});

// ==================================================================
// ============ STRIPE PAYMENT / SUBSCRIPTION API ===================
// Rules:
//  - Frontend er success redirect ke trust kora hoy NA. Session Stripe
//    theke server-side retrieve kore verify kora hoy, ar webhook o
//    signature check kore (webhook = authoritative).
//  - Secret key backend .env e thake.
//  - Payment records IMMUTABLE: shudhu insert/upsert. Kono
//    PUT/PATCH/DELETE route nei — admin o record edit korte parbe na.
// ==================================================================

// ---------- POST /payments/verify : success page theke session_id ashe ----------
// Backend Stripe diye nijei check kore "payment holei" premium dey.
app.post("/payments/verify", verifyToken, async (req, res) => {
  try {
    if (!requireStripe(res)) return;

    const { sessionId } = req.body || {};

    if (!sessionId || typeof sessionId !== "string") {
      return res.status(400).send({ message: "sessionId is required" });
    }

    // Stripe er nijer data — frontend er dawa na, Stripe-i source of truth
    const session = await stripe.checkout.sessions.retrieve(sessionId, {
      expand: ["payment_intent", "subscription"],
    });

    const userId = session.metadata?.userId;
    const requesterId = getUserIdFromToken(req.user);

    // Nijer session na hole premium nite parbe na
    // (ar checkout session to backend nijei banay — onno vendor er
    // session banano jabe na, karon user info client theke ney na)
    if (!userId || userId !== requesterId) {
      return res
        .status(403)
        .send({ message: "This payment does not belong to your account." });
    }

    const paid = session.payment_status === "paid";

    if (!paid) {
      return res.send({
        success: false,
        verified: false,
        message: "Payment is not complete yet.",
        payment: {
          sessionId: session.id,
          status: session.status,
          paymentStatus: session.payment_status,
        },
      });
    }

    // ============ PAYMENT SAVE + PREMIUM UPDATE ============
    const record = await fulfillCheckoutSession(session, "api");

    res.send({
      success: true,
      verified: true,
      message: "Payment verified. Premium is active.",
      payment: record,
    });
  } catch (err) {
    console.error("Payment verify error:", err);
    res
      .status(500)
      .send({ message: err.message || "Payment verification failed" });
  }
});

// ---------- POST /payments/webhook : Stripe theke event (authoritative) ----------
// Local test: `stripe listen --forward-to localhost:8000/payments/webhook`
app.post("/payments/webhook", async (req, res) => {
  try {
    if (!requireStripe(res)) return;

    const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;
    if (!webhookSecret) {
      return res.status(500).send({
        message:
          "STRIPE_WEBHOOK_SECRET is not set in the backend .env file.",
      });
    }

    let event;
    try {
      event = stripe.webhooks.constructEvent(
        req.rawBody || "",
        req.headers["stripe-signature"],
        webhookSecret,
      );
    } catch (err) {
      return res
        .status(400)
        .send({ message: `Webhook signature verification failed: ${err.message}` });
    }

    switch (event.type) {
      // Payment successful -> transaction save + premium on
      case "checkout.session.completed": {
        const session = event.data.object;

        if (session.payment_status === "paid") {
          await fulfillCheckoutSession(session, "webhook");
        }
        break;
      }

      // Subscription cancelled / expired / ended -> premium off
      case "customer.subscription.deleted": {
        const subscription = event.data.object;
        const userId = subscription.metadata?.userId;

        if (userId && ObjectId.isValid(userId)) {
          await setPremiumStatus(userId, false, {
            subscriptionId: subscription.id,
            subscriptionStatus: subscription.status,
            subscriptionEndedAt: new Date(),
          });
        } else {
          // Metadata na thakle oi subscription diye user khuje premium off
          await userCollection.updateOne(
            { subscriptionId: subscription.id },
            {
              $set: {
                premium: false,
                plan: "free",
                subscriptionStatus: subscription.status,
                subscriptionEndedAt: new Date(),
                updatedAt: new Date(),
              },
            },
          );
        }
        break;
      }

      // Renewal invoice paid -> premium abar on (idempotent)
      case "invoice.paid": {
        const invoice = event.data.object;
        const subscriptionId =
          typeof invoice.subscription === "string"
            ? invoice.subscription
            : invoice.subscription?.id || "";

        if (subscriptionId) {
          await userCollection.updateOne(
            { subscriptionId },
            {
              $set: {
                premium: true,
                plan: "premium",
                subscriptionStatus: "active",
                updatedAt: new Date(),
              },
            },
          );
        }
        break;
      }

      default:
        // Baki event (checkout.session.expired, invoice.payment_failed...)
        // ekhono kono action nei — log kore rakhchi.
        console.log(`Stripe webhook ignored: ${event.type}`);
    }

    res.send({ received: true });
  } catch (err) {
    console.error("Stripe webhook error:", err);
    res.status(500).send({ message: err.message || "Webhook failed" });
  }
});

// ---------- GET /payments/subscription-status : nijer plan status ----------
// NOTE: better-auth session cookie-cache 7 din cache kore, tai premium
// flag session theke na, USER COLLECTION (DB) theke nite hobe.
app.get("/payments/subscription-status", verifyToken, async (req, res) => {
  try {
    const userId = getUserIdFromToken(req.user);
    const user = await findUserByToken(req.user);

    if (!user) return res.status(404).send({ message: "User not found" });

    let premium = user.premium === true;
    let subscriptionStatus = user.subscriptionStatus || "";
    let currentPeriodEnd = null;

    // ============ EXPIRATION CHECK (best effort) ============
    // Stripe e subscription ta ekhono active kina check — cancel/
    // expire hoye gele premium flag DB tei off kore dey.
    if (premium && user.subscriptionId && stripe) {
      try {
        const subscription = await stripe.subscriptions.retrieve(
          user.subscriptionId,
        );

        subscriptionStatus = subscription.status;

        // basil API te period end subscription item e thake
        const periodEnd =
          subscription.current_period_end ||
          subscription.items?.data?.[0]?.current_period_end;

        currentPeriodEnd = periodEnd ? new Date(periodEnd * 1000) : null;

        const stillActive = ["trialing", "active", "past_due"].includes(
          subscription.status,
        );

        if (!stillActive) {
          premium = false;
          await setPremiumStatus(userId, false, {
            subscriptionStatus: subscription.status,
            subscriptionEndedAt: new Date(),
          });
        }
      } catch (err) {
        // Stripe call fail holeo purano flag-i thakbe (request fail kore na)
        console.error("Subscription status check failed:", err.message);
      }
    }

    res.send({
      premium,
      plan: premium ? "premium" : "free",
      planLabel: premium ? "Premium" : "Free",
      subscriptionStatus,
      currentPeriodEnd,
      activeItemLimit: premium ? null : FREE_ACTIVE_ITEM_LIMIT,
    });
  } catch (err) {
    console.error("Subscription status error:", err);
    res
      .status(500)
      .send({ message: "Failed to fetch subscription status" });
  }
});

// ---------- POST /payments/cancel-subscription : vendor nijer subscription cancel ----------
app.post("/payments/cancel-subscription", verifyToken, async (req, res) => {
  try {
    if (!requireStripe(res)) return;

    const userId = getUserIdFromToken(req.user);
    const user = await findUserByToken(req.user);

    if (!user?.subscriptionId) {
      return res
        .status(400)
        .send({ message: "No active subscription found for your account." });
    }

    // Shudhu nijer subscription cancel kora jabe (user lookup nijer diyei hoy)
    const subscription = await stripe.subscriptions.cancel(
      user.subscriptionId,
    );

    await setPremiumStatus(userId, false, {
      subscriptionId: subscription.id,
      subscriptionStatus: subscription.status,
      subscriptionEndedAt: new Date(),
    });

    res.send({
      success: true,
      message: "Subscription cancelled. You are back on the Free plan.",
      subscriptionStatus: subscription.status,
    });
  } catch (err) {
    console.error("Cancel subscription error:", err);
    res
      .status(500)
      .send({ message: err.message || "Failed to cancel subscription" });
  }
});

// ---------- GET /payments/transactions : admin er jonno READ-ONLY list ----------
// Payment records immutable — shudhu GET, kono update route nei.
app.get("/payments/transactions", verifyAdmin, async (req, res) => {
  try {
    const transactions = await transactionCollection
      .find()
      .sort({ createdAt: -1 })
      .toArray();

    res.send(transactions);
  } catch (err) {
    res
      .status(500)
      .send({ message: "Failed to fetch transactions", error: err.message });
  }
});

// ---------- GET /admin/stats : admin overview er dynamic numbers ----------
// (users collection er naam better-auth "user" — pizzahub db te)
app.get("/admin/stats", verifyAdmin, async (req, res) => {
  try {
    const [
      totalUsers,
      totalVendors,
      totalCustomers,
      totalAdmins,
      totalItems,
      pendingItems,
      totalTransactions,
      itemsByStatus,
    ] = await Promise.all([
        userCollection.countDocuments(),
        userCollection.countDocuments({ role: "vendor" }),
        userCollection.countDocuments({ role: "customer" }),
        userCollection.countDocuments({ role: "admin" }),
        menuCollection.countDocuments(),
        menuCollection.countDocuments({ status: "pending" }),
        transactionCollection.countDocuments(),
        // Chart er jonno status-wise breakdown (status missing -> approved)
        menuCollection
          .aggregate([
            {
              $group: {
                _id: { $ifNull: ["$status", "approved"] },
                count: { $sum: 1 },
              },
            },
          ])
          .toArray(),
      ]);

    res.send({
      totalUsers,
      totalVendors,
      totalCustomers,
      totalAdmins,
      totalItems,
      pendingItems,
      // Transactions collection (Stripe payment records) theke count ashe
      totalTransactions,
      itemsByStatus: itemsByStatus.map((row) => ({
        status: row._id || "approved",
        count: row.count,
      })),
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
