# FinCore — Digital Wallet, Ledger & Payment Processing Platform

Educational starter based on the supplied assessment handbook.

## Included
- Next.js frontend landing page
- Express REST API: registration, login, wallet summary, transaction history and transfers
- PostgreSQL schema: customers, wallets, double-entry ledger, payment intents and audit logs
- Redis service in Docker Compose
- FastAPI analytics health and overview endpoints
- JWT authentication and bcrypt password hashing
- Atomic transfer transaction with debit and credit ledger legs, balance/currency checks and idempotency key

## Important
This is an MVP starter, not a production banking platform and does not complete all 15 mandatory assessments. Payment provider integration, MFA, full RBAC enforcement, reconciliation, dispute/refund flows, webhook signature verification, queue workers, automated tests, CI security scanning, TLS deployment, encrypted backups and disaster recovery drills remain to be implemented and tested. Use synthetic data only.

## Setup
1. Copy `.env.example` to `.env`; replace `JWT_SECRET` with a long random value.
2. From root: `docker compose up -d`
3. API terminal: `cd apps/api`; `npm install`; `npm run dev`
4. Frontend terminal: `cd apps/web`; `npm install`; `npm run dev`
5. Optional analytics terminal: `cd services/analytics`; `python -m venv .venv`; `.venv\Scripts\Activate.ps1`; `pip install -r requirements.txt`; `uvicorn main:app --reload --port 8001`

URLs: frontend http://localhost:3000, API health http://localhost:4000/health, analytics docs http://localhost:8001/docs.

## API flow
- POST `/api/auth/register`: `{"fullName":"Demo Customer","email":"demo@example.test","password":"DemoPass123!"}`
- POST `/api/auth/login`: `{"email":"demo@example.test","password":"DemoPass123!"}`
- Send returned accessToken as `Authorization: Bearer <token>` to `/api/wallet` and `/api/wallet/transactions`.
- Transfer endpoint: POST `/api/transfers` with `recipientWalletId`, positive `amount`, and unique `idempotencyKey`. Create a second customer first. The demo intentionally has no public wallet-funding endpoint.

## Assessment status
This provides foundations for Assessments 01–03 and partial foundations for 04, 05, 09 and 10. It is not evidence of full acceptance. Complete and test every assessment before claiming completion.
