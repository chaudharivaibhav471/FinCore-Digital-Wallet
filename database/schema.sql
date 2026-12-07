CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE IF NOT EXISTS customers (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(), full_name TEXT NOT NULL,
 email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'customer' CHECK(role IN ('customer','support','operations','finance_admin','platform_admin')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS wallets (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(), customer_id UUID NOT NULL REFERENCES customers(id),
 currency CHAR(3) NOT NULL DEFAULT 'INR', status TEXT NOT NULL DEFAULT 'active'
 CHECK(status IN ('active','frozen','closed')), created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 UNIQUE(customer_id,currency)
);
CREATE TABLE IF NOT EXISTS ledger_transactions (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(), idempotency_key TEXT UNIQUE,
 transaction_type TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'posted',
 description TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS ledger_entries (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(), transaction_id UUID NOT NULL REFERENCES ledger_transactions(id),
 wallet_id UUID NOT NULL REFERENCES wallets(id), entry_type TEXT NOT NULL CHECK(entry_type IN ('debit','credit')),
 amount NUMERIC(18,2) NOT NULL CHECK(amount>0), currency CHAR(3) NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ledger_wallet_created ON ledger_entries(wallet_id,created_at DESC);
CREATE TABLE IF NOT EXISTS payment_intents (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(), wallet_id UUID NOT NULL REFERENCES wallets(id),
 amount NUMERIC(18,2) NOT NULL CHECK(amount>0), currency CHAR(3) NOT NULL,
 status TEXT NOT NULL DEFAULT 'created', provider_reference TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS audit_logs (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(), actor_id UUID, action TEXT NOT NULL,
 entity_type TEXT NOT NULL, entity_id UUID, metadata JSONB NOT NULL DEFAULT '{}', created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
