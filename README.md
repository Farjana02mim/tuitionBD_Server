# 🎓 TuitionDesk - Tuition Management System (Server)

A REST API for a full-stack tuition management platform that connects students with tutors, with role-based access control and Stripe checkout.

## 🌐 Live Links & Repositories

| Resource | URL |
| --- | --- |
| Live Site | https://tuition-bd-client.vercel.app/ |
| Server API | https://tuition-bd-server-xi.vercel.app/ |
| Client Repository | https://github.com/Farjana02mim/tuitionBD_Client |
| Server Repository | https://github.com/Farjana02mim/tuitionBD_Server |

---

## 🎯 Project Purpose

1. **Students** post tuition requirements, review applications, and hire tutors through Stripe.
2. **Tutors** find approved tuitions, apply with an expected salary, and track ongoing jobs and earnings.
3. **Admins** moderate tuition posts, manage users, and review platform payments.

---

## 🚀 Features

- Firebase Authentication (Email/Password and Google)
- Server-side role checks for student, tutor and admin
- Tuition search, filtering, sorting and pagination
- Tutor applications with accept (hire) and reject
- Stripe checkout (test mode) and payment history
- Tutor ratings and reviews
- In-app messaging and notifications
- Class scheduling
- Bookmarking tutors and tuitions
- Contact form

---

## 🛠️ Technology Stack

- **Runtime:** Node.js
- **Framework:** Express.js (CommonJS)
- **Database:** MongoDB Atlas (native driver)
- **Authentication:** Firebase Admin SDK
- **Payments:** Stripe
- **Deployment:** Vercel

---

## 📡 Main API Endpoints

| Method | Endpoint | Access |
| --- | --- | --- |
| GET | `/health` | Public |
| GET | `/tuitions`, `/tuitions/:id` | Public |
| GET | `/tutors`, `/tutors/:id` | Public |
| GET | `/tutors/:id/reviews` | Public |
| POST | `/tutors/:id/reviews` | Student |
| POST | `/tuitions` | Student |
| POST | `/applications` | Tutor |
| POST | `/create-checkout-session` | Student |
| POST | `/verify-payment` | Authenticated |
| GET, POST | `/bookmarks`, `/chats`, `/classes` | Authenticated (class creation: Tutor) |
| GET | `/notifications` | Authenticated |
| GET | `/admin/stats` | Admin |
| POST | `/contact` | Public |

---

## ⚙️ Getting Started

```bash
git clone https://github.com/Farjana02mim/tuitionBD_Server.git
cd tuitionBD_Server
npm install
```

Create a `.env` file:

```env
PORT=5000
CLIENT_URL=http://localhost:5173
DB_USER=your_mongodb_username
DB_PASS=your_mongodb_password
FB_SERVICE_KEY=your_base64_encoded_firebase_service_account_json
STRIPE_SECRET_KEY=sk_test_your_stripe_secret_key
```

Run the server:

```bash
node index.js
```

For production, set `CLIENT_URL=https://tuition-bd-client.vercel.app` (no trailing slash).

---

## 📦 Dependencies

`express`, `cors`, `dotenv`, `mongodb`, `firebase-admin`, `stripe`, `resend`

---

## 👩‍💻 Author

**Farjana Akter Mim** - [GitHub](https://github.com/Farjana02mim)