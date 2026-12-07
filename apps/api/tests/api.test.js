
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { randomUUID } = require('crypto');
const jwt = require('jsonwebtoken');

const app = require('../src/server');
const { pool } = require('../src/db');

let token;
let walletId;
let customerId;
let paymentIntentId;

const testUser = {
  fullName: 'FinCore Test User',
  email: `test_${randomUUID()}@example.com`,
  password: 'TestPassword@123'
};

// ==========================================
// TEST SETUP
// ==========================================

before(async () => {
  // Register a fresh test customer
  const registration = await request(app)
    .post('/api/auth/register')
    .send(testUser);

  assert.equal(registration.status, 201);

  walletId = registration.body.wallet.id;
  customerId = registration.body.customer.id;

  // Login and obtain JWT
  const login = await request(app)
    .post('/api/auth/login')
    .send({
      email: testUser.email,
      password: testUser.password
    });

  assert.equal(login.status, 200);
  token = login.body.accessToken;
});

// ==========================================
// HEALTH TEST
// ==========================================

test('Health endpoint should return database status', async () => {
  const response = await request(app).get('/health');

  assert.equal(response.status, 200);
  assert.equal(response.body.status, 'ok');
  assert.equal(response.body.database, 'connected');
});

// ==========================================
// REGISTRATION TESTS
// ==========================================

test('Registration should reject a short password', async () => {
  const response = await request(app)
    .post('/api/auth/register')
    .send({
      fullName: 'Test User',
      email: `short_${randomUUID()}@example.com`,
      password: '123'
    });

  assert.equal(response.status, 400);
});

test('Customer registration should create a wallet', async () => {
  assert.ok(walletId);
  assert.ok(customerId);
});

// ==========================================
// LOGIN TEST
// ==========================================

test('Login should return a JWT access token', async () => {
  assert.ok(token);
  assert.equal(typeof token, 'string');
});

// ==========================================
// AUTHENTICATION TESTS
// ==========================================

test('Wallet endpoint should reject unauthenticated requests', async () => {
  const response = await request(app).get('/api/wallet');

  assert.equal(response.status, 401);
});

test('Authenticated customer should access their wallet', async () => {
  const response = await request(app)
    .get('/api/wallet')
    .set('Authorization', `Bearer ${token}`);

  assert.equal(response.status, 200);
  assert.ok(Array.isArray(response.body.wallets));

  assert.ok(
    response.body.wallets.some(
      wallet => wallet.id === walletId
    )
  );
});

test('Authenticated customer should access transaction history', async () => {
  const response = await request(app)
    .get('/api/wallet/transactions')
    .set('Authorization', `Bearer ${token}`);

  assert.equal(response.status, 200);
  assert.ok(Array.isArray(response.body.transactions));
});

// ==========================================
// ROLE-BASED ACCESS CONTROL TESTS
// ==========================================

test('Customer should not access admin audit logs', async () => {
  const response = await request(app)
    .get('/api/admin/audit-logs')
    .set('Authorization', `Bearer ${token}`);

  assert.equal(response.status, 403);
});

test('Platform admin should access audit logs', async () => {
  // Promote temporary test customer
  const result = await pool.query(
    `UPDATE customers
     SET role = 'platform_admin'
     WHERE id = $1
     RETURNING id`,
    [customerId]
  );

  assert.equal(result.rowCount, 1);

  const adminToken = jwt.sign(
    {
      sub: customerId,
      role: 'platform_admin'
    },
    process.env.JWT_SECRET,
    {
      expiresIn: '2h'
    }
  );

  const response = await request(app)
    .get('/api/admin/audit-logs')
    .set('Authorization', `Bearer ${adminToken}`);

  assert.equal(response.status, 200);
  assert.ok(Array.isArray(response.body.auditLogs));
});

// ==========================================
// PAYMENT INTENT TESTS
// ==========================================

test('Customer should create a payment intent', async () => {
  const response = await request(app)
    .post('/api/payments/intents')
    .set('Authorization', `Bearer ${token}`)
    .send({
      amount: 250,
      currency: 'INR'
    });

  assert.equal(response.status, 201);
  assert.equal(response.body.payment.status, 'created');

  paymentIntentId = response.body.payment.id;

  assert.ok(paymentIntentId);
});

test('Customer should retrieve payment intent status', async () => {
  assert.ok(paymentIntentId);

  const response = await request(app)
    .get(`/api/payments/intents/${paymentIntentId}`)
    .set('Authorization', `Bearer ${token}`);

  assert.equal(response.status, 200);
  assert.equal(response.body.payment.status, 'created');
});

test('Customer should simulate successful payment', async () => {
  const response = await request(app)
    .post(`/api/payments/intents/${paymentIntentId}/simulate`)
    .set('Authorization', `Bearer ${token}`)
    .send({
      outcome: 'succeeded'
    });

  assert.equal(response.status, 200);
  assert.equal(response.body.payment.status, 'succeeded');
});

// ==========================================
// CLOSE DATABASE CONNECTION
// ==========================================

after(async () => {
  await pool.end();
});
