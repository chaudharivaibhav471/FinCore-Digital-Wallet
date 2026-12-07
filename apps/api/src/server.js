
require('dotenv').config({
  path: require('path').resolve(__dirname, '../../../.env')
});

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { pool } = require('./db');

const app = express();

app.use(helmet());
app.use(cors());
app.use(express.json({ limit: '10kb' }));

// ==========================================
// AUTHENTICATION
// ==========================================

const auth = (req, res, next) => {
  try {
    const authorization = req.headers.authorization || '';
    const token = authorization.replace(/^Bearer\s+/i, '');

    if (!token) {
      return res.status(401).json({
        error: 'Bearer token required'
      });
    }

    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({
      error: 'Invalid or expired token'
    });
  }
};

// ==========================================
// ROLE-BASED ACCESS CONTROL
// ==========================================

const requireRole = (...allowedRoles) => {
  return (req, res, next) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      return res.status(403).json({
        error: 'Access denied: insufficient permissions'
      });
    }

    next();
  };
};

// ==========================================
// HEALTH CHECK
// ==========================================

app.get('/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');

    res.json({
      status: 'ok',
      service: 'fincore-api',
      database: 'connected'
    });
  } catch (error) {
    res.status(503).json({
      status: 'error',
      service: 'fincore-api',
      database: 'disconnected'
    });
  }
});

// ==========================================
// CUSTOMER REGISTRATION
// ==========================================

app.post('/api/auth/register', async (req, res) => {
  const { fullName, email, password } = req.body || {};

  if (
    typeof fullName !== 'string' ||
    !fullName.trim() ||
    typeof email !== 'string' ||
    !email.trim() ||
    typeof password !== 'string' ||
    password.length < 8
  ) {
    return res.status(400).json({
      error: 'Full name, valid email and password (8+ characters) are required'
    });
  }

  let client;

  try {
    client = await pool.connect();
    await client.query('BEGIN');

    const hash = await bcrypt.hash(password, 12);

    const result = await client.query(
      `INSERT INTO customers(full_name, email, password_hash)
       VALUES($1, $2, $3)
       RETURNING id, full_name, email, role`,
      [fullName.trim(), email.trim().toLowerCase(), hash]
    );

    const customer = result.rows[0];

    const wallet = await client.query(
      `INSERT INTO wallets(customer_id)
       VALUES($1)
       RETURNING id, currency, status`,
      [customer.id]
    );

    await client.query('COMMIT');

    return res.status(201).json({
      message: 'Registration successful',
      customer,
      wallet: wallet.rows[0]
    });

  } catch (error) {
    if (client) {
      await client.query('ROLLBACK').catch(() => {});
    }

    if (error.code === '23505') {
      return res.status(409).json({
        error: 'Email already registered'
      });
    }

    console.error('Registration error:', error.message);

    return res.status(500).json({
      error: 'Registration failed'
    });
  } finally {
    if (client) client.release();
  }
});

// ==========================================
// CUSTOMER LOGIN
// ==========================================

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body || {};

  if (
    typeof email !== 'string' ||
    typeof password !== 'string' ||
    !email.trim() ||
    !password
  ) {
    return res.status(400).json({
      error: 'Email and password are required'
    });
  }

  try {
    const result = await pool.query(
      `SELECT id, full_name, email, password_hash, role
       FROM customers
       WHERE email = $1`,
      [email.trim().toLowerCase()]
    );

    const user = result.rows[0];

    if (
      !user ||
      !(await bcrypt.compare(password, user.password_hash))
    ) {
      return res.status(401).json({
        error: 'Invalid credentials'
      });
    }

    const token = jwt.sign(
      {
        sub: user.id,
        role: user.role
      },
      process.env.JWT_SECRET,
      { expiresIn: '2h' }
    );

    return res.json({
      accessToken: token,
      tokenType: 'Bearer',
      expiresIn: 7200
    });

  } catch (error) {
    console.error('Login error:', error.message);

    return res.status(500).json({
      error: 'Login failed'
    });
  }
});

// ==========================================
// CUSTOMER WALLET
// ==========================================

app.get(
  '/api/wallet',
  auth,
  requireRole('customer'),
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT
           w.id,
           w.currency,
           w.status,
           COALESCE(
             SUM(
               CASE
                 WHEN e.entry_type = 'credit' THEN e.amount
                 ELSE -e.amount
               END
             ),
             0
           )::numeric(18,2) AS balance
         FROM wallets w
         LEFT JOIN ledger_entries e ON e.wallet_id = w.id
         WHERE w.customer_id = $1
         GROUP BY w.id
         ORDER BY w.created_at DESC`,
        [req.user.sub]
      );

      return res.json({
        wallets: result.rows
      });

    } catch (error) {
      console.error('Wallet error:', error.message);

      return res.status(500).json({
        error: 'Unable to fetch wallet'
      });
    }
  }
);

// ==========================================
// TRANSACTION HISTORY
// ==========================================

app.get(
  '/api/wallet/transactions',
  auth,
  requireRole('customer'),
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT
           t.id,
           t.transaction_type,
           t.status,
           t.description,
           t.created_at,
           e.entry_type,
           e.amount,
           e.currency
         FROM wallets w
         JOIN ledger_entries e ON e.wallet_id = w.id
         JOIN ledger_transactions t ON t.id = e.transaction_id
         WHERE w.customer_id = $1
         ORDER BY t.created_at DESC
         LIMIT 100`,
        [req.user.sub]
      );

      return res.json({
        transactions: result.rows
      });

    } catch (error) {
      console.error('Transaction history error:', error.message);

      return res.status(500).json({
        error: 'Unable to fetch transactions'
      });
    }
  }
);

// ==========================================
// ADMIN AUDIT LOGS
// ==========================================

app.get(
  '/api/admin/audit-logs',
  auth,
  requireRole(
    'support',
    'operations',
    'finance_admin',
    'platform_admin'
  ),
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT
           id,
           actor_id,
           action,
           entity_type,
           entity_id,
           metadata,
           created_at
         FROM audit_logs
         ORDER BY created_at DESC
         LIMIT 100`
      );

      return res.json({
        auditLogs: result.rows
      });

    } catch (error) {
      console.error('Audit log error:', error.message);

      return res.status(500).json({
        error: 'Unable to fetch audit logs'
      });
    }
  }
);

// ==========================================
// PAYMENT INTENT CREATION
// ==========================================

app.post(
  '/api/payments/intents',
  auth,
  requireRole('customer'),
  async (req, res) => {
    const { amount, currency = 'INR' } = req.body || {};
    const amountString = String(amount ?? '');

    if (
      !/^\d+(\.\d{1,2})?$/.test(amountString) ||
      !Number.isFinite(Number(amount)) ||
      Number(amount) <= 0 ||
      typeof currency !== 'string' ||
      !/^[A-Z]{3}$/.test(currency)
    ) {
      return res.status(400).json({
        error: 'Valid positive amount and three-letter currency required'
      });
    }

    try {
      const wallet = await pool.query(
        `SELECT id, currency
         FROM wallets
         WHERE customer_id = $1
           AND status = 'active'
           AND currency = $2`,
        [req.user.sub, currency]
      );

      if (!wallet.rowCount) {
        return res.status(404).json({
          error: 'Active wallet not found for this currency'
        });
      }

      const reference = `DEMO-${crypto.randomUUID()}`;

      const result = await pool.query(
        `INSERT INTO payment_intents
         (wallet_id, amount, currency, status, provider_reference)
         VALUES ($1, $2, $3, 'created', $4)
         RETURNING id, wallet_id, amount, currency,
                   status, provider_reference, created_at`,
        [wallet.rows[0].id, Number(amount), currency, reference]
      );

      return res.status(201).json({
        message: 'Payment intent created',
        payment: result.rows[0],
        provider: 'FinCore Demo Provider'
      });

    } catch (error) {
      console.error('Payment intent error:', error.message);

      return res.status(500).json({
        error: 'Unable to create payment intent'
      });
    }
  }
);

// ==========================================
// GET PAYMENT STATUS
// ==========================================

app.get(
  '/api/payments/intents/:id',
  auth,
  requireRole('customer'),
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT
           p.id,
           p.amount,
           p.currency,
           p.status,
           p.provider_reference,
           p.created_at
         FROM payment_intents p
         JOIN wallets w ON w.id = p.wallet_id
         WHERE p.id = $1
           AND w.customer_id = $2`,
        [req.params.id, req.user.sub]
      );

      if (!result.rowCount) {
        return res.status(404).json({
          error: 'Payment intent not found'
        });
      }

      return res.json({
        payment: result.rows[0]
      });

    } catch (error) {
      console.error('Payment status error:', error.message);

      return res.status(500).json({
        error: 'Unable to fetch payment status'
      });
    }
  }
);

// ==========================================
// SIMULATED PAYMENT PROVIDER
// DEVELOPMENT ONLY
// ==========================================

app.post(
  '/api/payments/intents/:id/simulate',
  auth,
  requireRole('customer'),
  async (req, res) => {
    const { outcome } = req.body || {};

    if (!['succeeded', 'failed'].includes(outcome)) {
      return res.status(400).json({
        error: 'Outcome must be succeeded or failed'
      });
    }

    const client = await pool.connect();

    try {
      await client.query('BEGIN');

      const result = await client.query(
        `UPDATE payment_intents p
         SET status = $1
         FROM wallets w
         WHERE p.wallet_id = w.id
           AND p.id = $2
           AND w.customer_id = $3
           AND p.status = 'created'
         RETURNING p.id, p.amount, p.currency,
                   p.status, p.provider_reference`,
        [outcome, req.params.id, req.user.sub]
      );

      if (!result.rowCount) {
        await client.query('ROLLBACK');

        return res.status(404).json({
          error: 'Pending payment intent not found'
        });
      }

      await client.query(
        `INSERT INTO audit_logs
         (actor_id, action, entity_type, entity_id, metadata)
         VALUES ($1, $2, $3, $4, $5)`,
        [
          req.user.sub,
          'PAYMENT_' + outcome.toUpperCase(),
          'payment_intent',
          result.rows[0].id,
          JSON.stringify({
            amount: result.rows[0].amount,
            currency: result.rows[0].currency
          })
        ]
      );

      await client.query('COMMIT');

      return res.json({
        message: 'Demo payment status updated',
        payment: result.rows[0]
      });

    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});

      console.error('Payment simulation error:', error.message);

      return res.status(500).json({
        error: 'Unable to update payment status'
      });
    } finally {
      client.release();
    }
  }
);

// ==========================================
// LEDGER RECONCILIATION
// ==========================================

app.get(
  '/api/admin/reconciliation',
  auth,
  requireRole('finance_admin', 'platform_admin'),
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT
           t.id AS transaction_id,
           t.transaction_type,
           t.status,
           COALESCE(
             SUM(e.amount) FILTER (
               WHERE e.entry_type = 'debit'
             ), 0
           ) AS total_debits,
           COALESCE(
             SUM(e.amount) FILTER (
               WHERE e.entry_type = 'credit'
             ), 0
           ) AS total_credits,
           COUNT(e.transaction_id) AS entry_count
         FROM ledger_transactions t
         LEFT JOIN ledger_entries e
           ON e.transaction_id = t.id
         GROUP BY t.id
         HAVING
           COALESCE(
             SUM(e.amount) FILTER (
               WHERE e.entry_type = 'debit'
             ), 0
           ) <> COALESCE(
             SUM(e.amount) FILTER (
               WHERE e.entry_type = 'credit'
             ), 0
           )
           OR COUNT(e.transaction_id) < 2
         ORDER BY t.id`
      );

      const summary = await pool.query(
        `SELECT
           COUNT(*) AS total_transactions,
           COUNT(*) FILTER (
             WHERE status = 'posted'
           ) AS posted_transactions
         FROM ledger_transactions`
      );

      return res.json({
        reconciliation:
          result.rowCount === 0 ? 'balanced' : 'issues_found',
        isBalanced: result.rowCount === 0,
        totalTransactions: Number(
          summary.rows[0].total_transactions
        ),
        postedTransactions: Number(
          summary.rows[0].posted_transactions
        ),
        issueCount: result.rowCount,
        issues: result.rows
      });

    } catch (error) {
      console.error('Reconciliation error:', error.message);

      return res.status(500).json({
        error: 'Ledger reconciliation failed'
      });
    }
  }
);

// ==========================================
// WALLET TRANSFER
// DOUBLE-ENTRY LEDGER + AUDIT LOGGING
// ==========================================

app.post(
  '/api/transfers',
  auth,
  requireRole('customer'),
  async (req, res) => {
    const {
      recipientWalletId,
      amount,
      idempotencyKey
    } = req.body || {};

    const amountString = String(amount ?? '');

    if (
      !recipientWalletId ||
      typeof idempotencyKey !== 'string' ||
      !idempotencyKey.trim() ||
      !/^\d+(\.\d{1,2})?$/.test(amountString)
    ) {
      return res.status(400).json({
        error: 'Recipient wallet, valid amount (maximum 2 decimals) and idempotency key are required'
      });
    }

    const value = Number(amountString);

    if (!Number.isFinite(value) || value <= 0) {
      return res.status(400).json({
        error: 'Transfer amount must be greater than zero'
      });
    }

    let client;

    try {
      client = await pool.connect();

      await client.query('BEGIN');

      const previous = await client.query(
        `SELECT id
         FROM ledger_transactions
         WHERE idempotency_key = $1`,
        [idempotencyKey.trim()]
      );

      if (previous.rowCount > 0) {
        await client.query('ROLLBACK');

        return res.status(409).json({
          error: 'Idempotency key already used'
        });
      }

      const sender = await client.query(
        `SELECT *
         FROM wallets
         WHERE customer_id = $1
           AND status = 'active'
         FOR UPDATE`,
        [req.user.sub]
      );

      const recipient = await client.query(
        `SELECT *
         FROM wallets
         WHERE id = $1
           AND status = 'active'
         FOR UPDATE`,
        [recipientWalletId]
      );

      if (!sender.rowCount || !recipient.rowCount) {
        throw new Error('Active sender or recipient wallet not found');
      }

      const source = sender.rows[0];
      const destination = recipient.rows[0];

      if (source.id === destination.id) {
        throw new Error('Cannot transfer to the same wallet');
      }

      if (source.currency !== destination.currency) {
        throw new Error('Currency mismatch');
      }

      const balance = await client.query(
        `SELECT
           COALESCE(
             SUM(
               CASE
                 WHEN entry_type = 'credit' THEN amount
                 ELSE -amount
               END
             ), 0
           ) AS balance
         FROM ledger_entries
         WHERE wallet_id = $1`,
        [source.id]
      );

      if (Number(balance.rows[0].balance) < value) {
        throw new Error('Insufficient funds');
      }

      const transaction = await client.query(
        `INSERT INTO ledger_transactions
         (idempotency_key, transaction_type, description)
         VALUES($1, 'transfer', 'Wallet transfer')
         RETURNING id`,
        [idempotencyKey.trim()]
      );

      await client.query(
        `INSERT INTO ledger_entries
         (transaction_id, wallet_id, entry_type, amount, currency)
         VALUES
         ($1, $2, 'debit', $3, $4),
         ($1, $5, 'credit', $3, $4)`,
        [
          transaction.rows[0].id,
          source.id,
          value,
          source.currency,
          destination.id
        ]
      );

      await client.query(
        `INSERT INTO audit_logs
         (actor_id, action, entity_type, entity_id, metadata)
         VALUES ($1, $2, $3, $4, $5)`,
        [
          req.user.sub,
          'WALLET_TRANSFER',
          'ledger_transaction',
          transaction.rows[0].id,
          JSON.stringify({
            amount: value,
            currency: source.currency,
            recipientWalletId: destination.id
          })
        ]
      );

      await client.query('COMMIT');

      return res.status(201).json({
        message: 'Transfer posted successfully',
        transactionId: transaction.rows[0].id,
        amount: value,
        currency: source.currency
      });

    } catch (error) {
      if (client) {
        await client.query('ROLLBACK').catch(() => {});
      }

      console.error('Transfer error:', error.message);

      return res.status(400).json({
        error: error.message || 'Transfer failed'
      });

    } finally {
      if (client) client.release();
    }
  }
);

// ==========================================
// START SERVER
// ==========================================

if (require.main === module) {
  const PORT = process.env.PORT || 4000;

  app.listen(PORT, () => {
    console.log(`FinCore API listening on ${PORT}`);
  });
}

// EXPORT FOR TESTING
module.exports = app;
