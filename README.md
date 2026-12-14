# PizzaHub Server (API)

Express.js + MongoDB REST API for **PizzaHub — Pizza Ordering & Delivery Platform**.
It handles role-based authorization (JWT verified against Better Auth's JWKS),
menu item approval, order management, and Stripe subscription payments
(Checkout Session + webhook) for vendors.

> Client repository: https://github.com/saifulanik191/pizzahub-client
> Live website: https://pizzahub-sage.vercel.app

## Important Features

- **JWT verification middleware** — every protected route verifies the
  Better Auth-issued JWT via the client's `/api/auth/jwks` endpoint.
  Invalid/expired tokens are rejected with **401**, wrong role with **403**.
- **Server-side role verification** — `verifyRole("admin" | "vendor" | "customer")`
  guards every protected API; roles are read from the signed token (or the
  database as source of truth), never from the request body.
- **Menu item approval workflow** — vendors submit items as `pending`;
  only an admin can `approve` / `reject` / change status. Public endpoints
  only ever return approved items.
- **Ownership checks** — vendors can only read/update/delete their own items
  and orders; admins can moderate anything.
- **Order rules** — delivery date/address/message are required, admins cannot
  place orders, vendors cannot order their own items, duplicate active orders
  (same item + delivery date) are rejected, only `pending` orders can be
  accepted/rejected (once) or cancelled by their owner.
- **Stripe subscription payments** — Checkout Session creation lives in the
  Next.js client; this server verifies the payment (`/payments/verify`),
  receives signed **webhooks** (`/payments/webhook`) and only then activates
  Premium. Transaction records are **immutable** (read-only for admins).
- **Free plan limit** — free-plan vendors may publish at most 3 active items;
  the limit is enforced in the database-backed premium flag, not the JWT.
- **Advanced search & sorting** (challenge requirement) on the public menu:
  `?search=`, `?category=`, `?location=`, `?sort=price|name&order=asc|desc`.
- **CORS restricted** to the configured `CLIENT_URL` in production.

## Technology Stack

- **Runtime:** Node.js (ES modules)
- **Framework:** Express 5
- **Database:** MongoDB (official `mongodb` driver, database `pizzahub`)
- **Auth:** Better Auth JWTs verified with `jose` (`createRemoteJWKSet` + `jwtVerify`)
- **Payments:** Stripe (`stripe` SDK — Checkout Sessions + webhooks)
- **Other npm packages:** `cors`, `dotenv`

## Environment Variables

Copy `.env.example` to `.env` and fill in the values. **Never commit `.env`.**

| Variable | Description |
| --- | --- |
| `MONGODB_URI` | MongoDB Atlas connection string (same database the client uses) |
| `CLIENT_URL` | Next.js client origin — used to verify JWTs via `/api/auth/jwks` (e.g. `http://localhost:3000`, production: the live site URL) |
| `STRIPE_SECRET_KEY` | Stripe secret key (server-only, never exposed to the browser) |
| `STRIPE_WEBHOOK_SECRET` | Stripe webhook signing secret (`stripe listen --print-secret` locally) |
| `PORT` | Optional, defaults to `8000` |

## Installation & Run Locally

```bash
# 1. Clone and install
git clone https://github.com/saifulanik191/pizzahub-server.git
cd pizzahub-server
npm install

# 2. Configure environment
cp .env.example .env
#    → fill MONGODB_URI, CLIENT_URL, STRIPE_* keys

# 3. Start the API (http://localhost:8000)
npm run dev        # or: npm start
```

Then start the client (`pizzahub-client`) on `http://localhost:3000`.

Optional — forward Stripe webhooks while testing payments locally:

```bash
stripe listen --forward-to localhost:8000/payments/webhook
```

## API Overview

### Public
| Method | Route | Purpose |
| --- | --- | --- |
| GET | `/` | Health check |
| GET | `/menu-items` | Approved items — `?search&category&location&sort&order` |
| GET | `/menu-items/:id` | Item details (non-approved only for owner/admin) |
| GET | `/categories` | Category list (tabs + dropdowns) |

### Authenticated (any role, `Authorization: Bearer <jwt>`)
| Method | Route | Purpose |
| --- | --- | --- |
| POST | `/categories` | Vendor creates a category |
| POST | `/orders` | Place an order (role rules enforced) |
| GET | `/orders/customer/:email` | Own orders (owner/admin only) |
| GET | `/orders/vendor/:email` | Orders for own items (owner/admin only) |
| PUT | `/orders/:id` | Vendor accepts/rejects a pending order (once) |
| POST | `/orders/:id/cancel` | Customer cancels own pending order |
| GET | `/payments/subscription-status` | Own plan status |
| POST | `/payments/verify` | Verify own checkout session (server-side) |
| POST | `/payments/cancel-subscription` | Cancel own subscription |

### Vendor only
| Method | Route | Purpose |
| --- | --- | --- |
| POST | `/menu-items` | Submit item (always `pending`, free-plan limit enforced) |
| GET | `/menu-items/vendor/:email` | Own items |
| PUT | `/menu-items/:id` | Update own item / toggle availability |
| DELETE | `/menu-items/:id` | Delete own item |

### Admin only
| Method | Route | Purpose |
| --- | --- | --- |
| GET | `/admin/stats` | Dashboard counters |
| GET | `/admin/users` | `?search&role` user list |
| GET | `/admin/menu-items` | `?search&status&category` all items |
| PATCH | `/admin/menu-items/:id/status` | Approve / reject / change status |
| DELETE | `/admin/menu-items/:id` | Remove inappropriate item |
| GET | `/payments/transactions` | Read-only payment records |

## Challenge Requirements — how they are implemented

**Advanced search & sorting (API query parameters).**
`GET /menu-items` accepts `search` (matches name or description with an
escaped, case-insensitive regex), `category` (exact, case-insensitive),
`location` (partial match), and `sort=price|name` with `order=asc|desc`.
The Browse Menu page sends these as query strings and also sorts client-side
for instant feedback while typing.

**JWT / token verification middleware flow.**
1. Client sends `Authorization: Bearer <jwt>` (obtained from Better Auth).
2. `verifyToken` rejects missing tokens with `401`.
3. `jose.createRemoteJWKSet(CLIENT_URL + "/api/auth/jwks")` fetches and caches
   the public keys; `jwtVerify` checks signature and expiry — failures return
   `401` (never `500`).
4. `verifyRole(...)` then checks the signed `role` claim (falling back to the
   `user` collection when the claim is absent). Wrong role → `403`.
5. Handlers re-check **resource ownership** (item/order belongs to the caller)
   before any update or delete, and all request bodies are validated
   server-side — client-sent IDs/roles are never trusted.

## Deployment

Configured for **Vercel** (`vercel.json` exports the Express app). Set the
environment variables above in the project settings and point `CLIENT_URL`
at the deployed Next.js site so CORS and JWKS verification both work.
