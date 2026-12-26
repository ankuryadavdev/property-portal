const assert = require('node:assert/strict');
const test = require('node:test');

// Mock `pg` module before loading db.js to simulate cloud PostgreSQL connection
const pgPath = require.resolve('pg');
const pgState = {
  lastPoolConfig: null,
  orders: [],
  settings: new Map(),
  nextOrderId: 1
};

class MockPool {
  constructor(cfg) {
    pgState.lastPoolConfig = cfg;
  }
  async connect() {
    return {
      query: async (sql, params = []) => this._runQuery(sql, params),
      release: () => {}
    };
  }
  async query(sql, params = []) {
    return this._runQuery(sql, params);
  }
  async _runQuery(sql, params = []) {
    const q = String(sql).trim();
    if (/CREATE TABLE|ALTER TABLE|CREATE INDEX|DO \$\$/i.test(q)) {
      return { rows: [] };
    }
    if (/INSERT INTO settings/i.test(q)) {
      const [k, v] = params;
      if (/DO NOTHING/i.test(q)) {
        if (!pgState.settings.has(k)) pgState.settings.set(k, v);
      } else {
        pgState.settings.set(k, v);
      }
      return { rows: [] };
    }
    if (/SELECT key, value FROM settings/i.test(q)) {
      return {
        rows: Array.from(pgState.settings.entries()).map(([key, value]) => ({ key, value }))
      };
    }
    if (/SELECT COUNT\(\*\)::int AS cnt FROM (villages|properties)/i.test(q)) {
      return { rows: [{ cnt: 0 }] };
    }
    if (/INSERT INTO orders/i.test(q)) {
      const [
        order_id, order_token, property_id, property_card_id, owner_name, father_name,
        village_code, village_name, district_name, user_mobile, amount, upi_id
      ] = params;
      const existing = pgState.orders.find(o => o.order_id === order_id);
      if (existing && /DO NOTHING/i.test(q)) return { rows: [] };
      const row = {
        id: pgState.nextOrderId++,
        order_id,
        order_token,
        property_id: String(property_id),
        property_card_id,
        owner_name,
        father_name,
        village_code,
        village_name,
        district_name,
        user_mobile,
        amount,
        upi_id,
        transaction_ref: params[12] || null,
        status: params[13] || 'pending',
        created_at: params[14] || new Date().toISOString(),
        updated_at: new Date().toISOString(),
        verified_at: params[15] || null,
        admin_notes: params[16] || ''
      };
      pgState.orders.push(row);
      return { rows: [row] };
    }
    if (/SELECT order_id FROM orders WHERE order_id = \$1/i.test(q)) {
      const [oid] = params;
      const hit = pgState.orders.find(o => o.order_id === oid);
      return { rows: hit ? [{ order_id: hit.order_id }] : [] };
    }
    if (/UPDATE orders SET[\s\n]*property_id =/i.test(q)) {
      const [oid, pid, pcid, owner, father, vcode, vname, dname, mob, amt, ref, status, verAt, notes] = params;
      const row = pgState.orders.find(o => o.order_id === oid);
      if (row) {
        if (pid && pid !== '0') row.property_id = pid;
        if (pcid) row.property_card_id = pcid;
        if (owner) row.owner_name = owner;
        if (father) row.father_name = father;
        if (vcode) row.village_code = vcode;
        if (vname) row.village_name = vname;
        if (dname) row.district_name = dname;
        if (mob && mob !== '9999999999') row.user_mobile = mob;
        row.amount = amt;
        if (ref) row.transaction_ref = ref;
        row.status = status;
        if (verAt) row.verified_at = verAt;
        if (notes) row.admin_notes = notes;
      }
      return { rows: row ? [row] : [] };
    }
    if (/SELECT order_id FROM orders WHERE LOWER\(TRIM\(transaction_ref\)\)/i.test(q)) {
      const [lowerRef, orderId, orderToken] = params;
      const hit = pgState.orders.find(
        o => o.transaction_ref &&
        String(o.transaction_ref).trim().toLowerCase() === lowerRef &&
        o.order_id !== orderId &&
        o.order_token !== orderToken
      );
      return { rows: hit ? [{ order_id: hit.order_id }] : [] };
    }
    if (/SELECT \* FROM orders WHERE property_id = \$1 AND user_mobile = \$2/i.test(q)) {
      const [pid, mob] = params;
      const hit = pgState.orders.slice().reverse().find(o => o.property_id === pid && o.user_mobile === mob);
      return { rows: hit ? [hit] : [] };
    }
    if (/SELECT \* FROM orders WHERE order_id = \$1 OR order_token = \$2/i.test(q)) {
      const [oid, tok] = params;
      const hit = pgState.orders.find(o => o.order_id === oid || o.order_token === tok);
      return { rows: hit ? [hit] : [] };
    }
    if (/SELECT \* FROM orders[\s\n]*WHERE \(order_id = \$1 OR order_token = \$2\)/i.test(q)) {
      const [oid, tok, mob] = params;
      const hit = pgState.orders.slice().reverse().find(
        o => (o.order_id === oid || o.order_token === tok) && (!mob || o.user_mobile === mob)
      );
      return { rows: hit ? [hit] : [] };
    }
    if (/UPDATE orders[\s\n]*SET transaction_ref = \$1/i.test(q)) {
      const [ref, mob, oid, tok] = params;
      const row = pgState.orders.find(o => o.order_id === oid || o.order_token === tok);
      if (!row) return { rows: [] };
      row.transaction_ref = ref;
      if (mob) row.user_mobile = mob;
      row.status = 'pending';
      return { rows: [row] };
    }
    if (/SELECT \* FROM orders WHERE transaction_ref IS NOT NULL/i.test(q)) {
      let rows = pgState.orders.filter(o => o.transaction_ref && o.transaction_ref.trim().length >= 6);
      let idx = 0;
      if (/AND status = \$/i.test(q)) {
        const statusFilter = params[idx++];
        if (statusFilter) rows = rows.filter(o => o.status === statusFilter);
      }
      if (/AND created_at >= \$/i.test(q)) {
        const fromIso = params[idx++];
        rows = rows.filter(o => new Date(o.created_at).getTime() >= new Date(fromIso).getTime());
      }
      if (/AND created_at <= \$/i.test(q)) {
        const toIso = params[idx++];
        rows = rows.filter(o => new Date(o.created_at).getTime() <= new Date(toIso).getTime());
      }
      return { rows: rows.slice().reverse() };
    }
    if (/UPDATE orders[\s\n]*SET status = \$1, verified_at = \$2, admin_notes = \$3/i.test(q)) {
      const [status, verifiedAt, notes, oid, numId] = params;
      const row = pgState.orders.find(o => o.order_id === oid || o.id === numId);
      if (!row) return { rows: [] };
      row.status = status;
      row.verified_at = verifiedAt;
      row.admin_notes = notes;
      return { rows: [row] };
    }
    return { rows: [] };
  }
}

require.cache[pgPath] = {
  id: pgPath,
  filename: pgPath,
  loaded: true,
  exports: { Pool: MockPool }
};

process.env.DATABASE_URL = 'postgresql://user:pass@ep-cloud-db.neon.tech/property_portal';

const { initDB, db } = require('./db');

test('PostgreSQL orders, approvals, and SQLite hybrid property catalog work together permanently', async () => {
  await initDB();
  assert.equal(db.isPostgres(), true);
  assert.equal(pgState.lastPoolConfig.ssl.rejectUnauthorized, false);
  assert.ok(pgState.lastPoolConfig.connectionTimeoutMillis >= 10000);

  // Verify SQLite catalog still works even when Postgres catalog tables have 0 rows
  const cov = await db.getAvailableCoverage();
  assert.ok(cov.totalVillages > 100);
  const first = cov.coverage[0];
  const props = await db.getVillageProperties(first.district, first.village_code, '', 1, 1);
  assert.ok(props.records.length > 0);
  const propId = String(props.records[0].id);

  // Create order -> persisted in Postgres immediately with exact amount
  const created = await db.createOrder({
    propertyId: propId,
    userMobile: '9876543210',
    amount: 299,
    upiId: 'ayts7667-1@okhdfcbank'
  });
  assert.equal(pgState.orders.length, 1);
  assert.equal(created.amount, 299);

  // Before UTR submitted, Admin list stays clean
  assert.equal((await db.getOrdersAdmin()).length, 0);

  // User submits UTR -> visible to Admin
  const submitted = await db.submitTransactionRef(created.order_id, created.order_token, '423987123456', '9876543210');
  assert.equal(submitted.transaction_ref, '423987123456');
  assert.equal((await db.getOrdersAdmin()).length, 1);

  // Admin approves -> status becomes verified in Postgres and order unlocks SQLite property details
  const approved = await db.verifyOrderAdmin(created.order_id, 'verified', 'Checked bank statement');
  assert.equal(approved.status, 'verified');

  const tracked = await db.getOrderForUser(created.order_id, created.order_token, '9876543210');
  assert.equal(tracked.is_unlocked, true);
  assert.equal(tracked.status, 'verified');
  assert.ok(tracked.property_details && tracked.property_details.property_card_id);

  // Import previous orders batch (both English & Hindi Excel headers + fallback date + merge upsert)
  const importRes = await db.importOrdersBatch([
    {
      'ऑर्डर आईडी (Order ID)': 'PROP-OLD-001',
      'स्थिति (Status)': 'सत्यापित (Verified)',
      'प्रॉपर्टी कार्ड आईडी (Property ID)': 'UP1234567890',
      'नागरिक का नाम (Owner Name)': 'राजेश कुमार',
      'पिता / पति का नाम': 'महेश',
      'ग्राम (Village)': 'अभैदोपुरा',
      'ग्राम कोड': '124838',
      'जनपद (District)': 'Agra',
      'मोबाइल नंबर': '9811112222',
      'शुल्क (Amount INR)': 299,
      'UPI UTR / संदर्भ संख्या': '411223344556'
    },
    {
      order_id: created.order_id,
      status: 'verified',
      admin_notes: 'Updated via backup merge',
      amount: 299,
      transaction_ref: '423987123456'
    }
  ], { fallbackDate: '2026-11-25' });

  assert.equal(importRes.importedCount, 1);
  assert.equal(importRes.updatedCount, 1);
  assert.equal((await db.getOrdersAdmin()).length, 2);

  // Date filter works cleanly for Last 30 Days vs older date range
  const oldRange = await db.getOrdersAdmin('', { fromDate: '2026-11-01', toDate: '2026-11-30' });
  assert.equal(oldRange.length, 1);
  assert.equal(oldRange[0].order_id, 'PROP-OLD-001');

  // Backup reminder date persists in settings
  await db.updateSettings({ db_backup_due_date: '2027-01-23' });
  const adminSettings = await db.getSettings(true);
  assert.equal(adminSettings.db_backup_due_date, '2027-01-23');
});
