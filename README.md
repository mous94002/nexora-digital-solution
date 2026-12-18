# NEXORA Backend (Node + Express + PostgreSQL)

## Deploy on Render
1. Push `nexora-backend/` to a GitHub repo.
2. Create a **Web Service** on Render (`npm start`).
3. Create a **PostgreSQL** database on Render and set Environment Variables:
   - `DATABASE_URL` = Render Postgres Internal Database URL
   - `ADMIN_API_KEY` = strong secret key
4. In your frontend HTML, send `POST /api/auth/register` on sign-up and `GET /api/admin/users` with header `x-admin-key: <ADMIN_API_KEY>` in the Admin Panel.
