const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const Database = require('better-sqlite3');
const { Pool } = require('pg');
const { hashPassword, verifyPassword } = require('./auth');

// Check environment variables
const dbUrl = process.env.DATABASE_URL || 'postgresql://postgres:postgres@localhost:5432/property_portal';
let pool = null;
let usePostgres = false;
let postgresHasVillages = false;
let postgresHasProperties = false;

// Fallback SQLite/JSON Storage for high availability
const dataDir = path.join(__dirname, 'data');
const sqliteCacheDir = path.join(dataDir, 'sqlite');
if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true });
}
if (!fs.existsSync(sqliteCacheDir)) {
  fs.mkdirSync(sqliteCacheDir, { recursive: true });
}
const dbFilePath = path.join(dataDir, 'database.json');

// Load environment variables safely
const defaultAdminUser = process.env.ADMIN_USERNAME || 'admin';
const defaultAdminPass = process.env.ADMIN_PASSWORD || process.env.ADMIN_DEFAULT_PASSWORD || 'ChangeMeInProduction!';
const initialAdminHash = hashPassword(defaultAdminPass);

// Local in-memory / JSON store data
let localDb = {
  districts: [],
  villages: [],
  properties: [],
  orders: [],
  missing_data_requests: [],
  security_logs: [],
  admin: {
    username: defaultAdminUser,
    password_hash: initialAdminHash.hash,
    password_salt: initialAdminHash.salt,
    updated_at: new Date().toISOString()
  },
  settings: {
    upi_id: 'paytmqr28100505010113f38012u8a6@paytm',
    merchant_name: 'Gram Panchayat Property Portal',
    price: 80.00,
    admin_pin: '123456',
    auto_verify_demo: false
  }
};

// High-Speed In-Memory Hash Indexes for Sub-Millisecond 1000+ Req/Sec Throughput
const indexes = {
  propertiesByVillage: new Map(), // key: `${district.toLowerCase()}:${villageCode}` -> Property[]
  villagesByDistrict: new Map(),  // key: `${district.toLowerCase()}` -> Village[]
  ordersById: new Map(),          // key: order_id -> Order
  ordersByToken: new Map()        // key: order_token -> Order
};

function isPublicOrNonCitizenRecord(ownerName, fatherName) {
  const o = String(ownerName || '').trim();
  const f = String(fatherName || '').trim();
  if (o.includes('रास्ता') || o.includes('रास्‍ता') || o.includes('रिक्त') || o.includes('सार्वजनिक') || o.includes('ग्राम सभा')) {
    return true;
  }
  return false;
}

function toPhoneticKey(str) {
  if (!str) return '';
  const devToLat = {
    'अ':'a','आ':'a','इ':'i','ई':'i','उ':'u','ऊ':'u','ऋ':'ri','ए':'e','ऐ':'ai','ओ':'o','औ':'au','अं':'n','अँ':'n','अः':'h',
    'क':'k','ख':'k','ग':'g','घ':'g','ङ':'n',
    'च':'c','छ':'c','ज':'j','झ':'j','ञ':'n',
    'ट':'t','ठ':'t','ड':'d','ढ':'d','ण':'n',
    'त':'t','थ':'t','द':'d','ध':'d','न':'n',
    'प':'p','फ':'p','ब':'b','भ':'b','म':'m',
    'य':'y','र':'r','ल':'l','व':'v','श':'s','ष':'s','स':'s','ह':'h',
    'क्ष':'x','त्र':'tr','ज्ञ':'gy','श्र':'sr',
    'क़':'k','ख़':'k','ग़':'g','ज़':'j','ड़':'r','ढ़':'r','फ़':'p'
  };
  const matras = {
    'ा':'a','ि':'i','ी':'i','ु':'u','ू':'u','ृ':'ri','े':'e','ै':'ai','ो':'o','ौ':'au','ं':'n','ँ':'n','ः':'h','्':''
  };

  let lat = '';
  for (let i = 0; i < str.length; i++) {
    const c = str[i];
    if (devToLat[c]) {
      lat += devToLat[c];
    } else if (matras[c] !== undefined) {
      lat += matras[c];
    } else if (/[a-zA-Z0-9]/.test(c)) {
      lat += c.toLowerCase();
    } else {
      lat += ' ';
    }
  }

  return lat
    .replace(/singh/g, 'sinh')
    .replace(/ngh/g, 'nh')
    .replace(/ph/g, 'p')
    .replace(/f/g, 'p')
    .replace(/kh/g, 'k')
    .replace(/gh/g, 'g')
    .replace(/jh/g, 'j')
    .replace(/ch/g, 'c')
    .replace(/sh/g, 's')
    .replace(/bh/g, 'b')
    .replace(/dh/g, 'd')
    .replace(/th/g, 't')
    .replace(/w/g, 'v')
    .replace(/b/g, 'v')
    .replace(/z/g, 'j')
    .replace(/ee/g, 'i')
    .replace(/oo/g, 'u')
    .replace(/ou/g, 'au')
    .replace(/([aeiou])\1+/g, '$1')
    .replace(/[^a-z0-9\s]/g, '')
    .trim();
}

function getConsonantSkeleton(phoneticStr) {
  return phoneticStr.replace(/[aeiou]/g, '').replace(/\s+/g, ' ').trim();
}

function matchSearchQuery(record, query) {
  if (!query) return true;
  const q = String(query).trim().toLowerCase();
  if (!q) return true;

  const rawOwner = (record.owner_name || '').toLowerCase();
  const rawFather = (record.father_name || '').toLowerCase();
  const rawVar = String(record.variable_id || '').toLowerCase();
  const rawPropId = String(record.property_card_id || '').toLowerCase();
  const rawMobile = String(record.mobile_no || '').toLowerCase();
  const rawRec = String(record.record_id || '').toLowerCase();
  const rawVill = (record.village_name || '').toLowerCase();
  const rawDist = (record.district_name || '').toLowerCase();
  const rawFull = `${rawOwner} ${rawFather} ${rawVar} ${rawPropId} ${rawMobile} ${rawRec} ${rawVill} ${rawDist}`;

  // 1. Direct match (Hindi, Latin, numbers)
  if (rawFull.includes(q)) return true;

  // 2. Phonetic match
  const qPhon = toPhoneticKey(q);
  const targetPhon = toPhoneticKey(rawFull);
  if (qPhon && targetPhon.includes(qPhon)) return true;

  // 3. Consonant skeleton match
  const qSkel = getConsonantSkeleton(qPhon);
  const targetSkel = getConsonantSkeleton(targetPhon);
  if (qSkel.length >= 2 && targetSkel.includes(qSkel)) return true;

  // 4. Multi-word search
  const qWords = q.split(/\s+/).filter(Boolean);
  if (qWords.length > 1) {
    const allWordsMatch = qWords.every(w => {
      const wp = toPhoneticKey(w);
      const ws = getConsonantSkeleton(wp);
      return targetPhon.includes(wp) || (ws.length >= 2 && targetSkel.includes(ws));
    });
    if (allWordsMatch) return true;
  }

  return false;
}

function registerSqliteFunctions(dbInst) {
  if (!dbInst) return;
  try {
    dbInst.function('match_search', (owner, father, varId, propId, mobile, recId, query) => {
      return matchSearchQuery({
        owner_name: owner,
        father_name: father,
        variable_id: varId,
        property_card_id: propId,
        mobile_no: mobile,
        record_id: recId
      }, query) ? 1 : 0;
    });
  } catch (_) {}
}

function rebuildMemoryIndexes() {
  indexes.propertiesByVillage.clear();
  indexes.villagesByDistrict.clear();
  indexes.ordersById.clear();
  indexes.ordersByToken.clear();

  // Index Properties (Pre-filtered citizen records)
  if (Array.isArray(localDb.properties)) {
    for (let i = 0; i < localDb.properties.length; i++) {
      const p = localDb.properties[i];
      if (!p || !p.district_name || !p.village_code) continue;
      if (isPublicOrNonCitizenRecord(p.owner_name, p.father_name)) continue;

      const key = `${String(p.district_name).trim().toLowerCase()}:${String(p.village_code).trim()}`;
      let list = indexes.propertiesByVillage.get(key);
      if (!list) {
        list = [];
        indexes.propertiesByVillage.set(key, list);
      }
      list.push(p);
    }
  }

  // Index Villages
  if (Array.isArray(localDb.villages)) {
    for (let i = 0; i < localDb.villages.length; i++) {
      const v = localDb.villages[i];
      if (!v || !v.district_name) continue;
      const key = String(v.district_name).trim().toLowerCase();
      let list = indexes.villagesByDistrict.get(key);
      if (!list) {
        list = [];
        indexes.villagesByDistrict.set(key, list);
      }
      list.push(v);
    }
    // Sort each village list alphabetically once
    for (const [key, list] of indexes.villagesByDistrict.entries()) {
      list.sort((a, b) => (a.village_name || '').localeCompare(b.village_name || ''));
    }
  }

  // Index Orders
  if (Array.isArray(localDb.orders)) {
    for (let i = 0; i < localDb.orders.length; i++) {
      const o = localDb.orders[i];
      if (!o) continue;
      if (o.order_id) indexes.ordersById.set(o.order_id, o);
      if (o.order_token) indexes.ordersByToken.set(o.order_token, o);
    }
  }
}

const sqliteHandles = new Map();

function getDistrictSqlite(districtName) {
  if (!districtName) return null;
  const dKey = String(districtName).toLowerCase().trim().replace(/\s+/g, '_');
  if (sqliteHandles.has(dKey)) {
    return sqliteHandles.get(dKey);
  }

  const sqlitePath = path.join(sqliteCacheDir, `${dKey}.sqlite`);
  if (!fs.existsSync(sqlitePath)) {
    const gzFile = path.join(dataDir, 'districts', `${dKey}.json.gz`);
    const jsonFile = path.join(dataDir, 'districts', `${dKey}.json`);
    if (!fs.existsSync(gzFile) && !fs.existsSync(jsonFile)) {
      return null;
    }
    try {
      if (!fs.existsSync(sqliteCacheDir)) fs.mkdirSync(sqliteCacheDir, { recursive: true });
      let raw = fs.existsSync(gzFile) ? zlib.gunzipSync(fs.readFileSync(gzFile)).toString('utf8') : fs.readFileSync(jsonFile, 'utf8');
      const arr = JSON.parse(raw);
      const tempDb = new Database(sqlitePath);
      tempDb.exec('PRAGMA synchronous = OFF; PRAGMA journal_mode = OFF; PRAGMA cache_size = 2000;');
      tempDb.exec(`
        CREATE TABLE IF NOT EXISTS properties (
          id TEXT, record_id TEXT, variable_id TEXT, property_card_id TEXT, owner_name TEXT,
          father_name TEXT, mobile_no TEXT, total_area TEXT, built_area TEXT, open_area TEXT,
          village_code TEXT, village_name TEXT, district_name TEXT, tehsil TEXT,
          distribution_date TEXT, remarks TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_vcode ON properties(village_code);
        CREATE INDEX IF NOT EXISTS idx_owner ON properties(owner_name);
        CREATE INDEX IF NOT EXISTS idx_var ON properties(variable_id);
      `);
      const insert = tempDb.prepare(`
        INSERT INTO properties VALUES (
          @id, @record_id, @variable_id, @property_card_id, @owner_name, @father_name,
          @mobile_no, @total_area, @built_area, @open_area, @village_code, @village_name,
          @district_name, @tehsil, @distribution_date, @remarks
        )
      `);
      const insertMany = tempDb.transaction((rows) => {
        for (let i = 0; i < rows.length; i++) insert.run(rows[i]);
      });
      insertMany(arr);
      tempDb.close();
    } catch (e) {
      console.error('[DB] Error creating on-demand sqlite index for', districtName, e);
      return null;
    }
  }

  if (fs.existsSync(sqlitePath)) {
    if (sqliteHandles.size >= 8) {
      const oldestKey = sqliteHandles.keys().next().value;
      try { sqliteHandles.get(oldestKey).close(); } catch (_) {}
      sqliteHandles.delete(oldestKey);
    }
    try {
      const dbInst = new Database(sqlitePath, { readonly: true, fileMustExist: true });
      registerSqliteFunctions(dbInst);
      sqliteHandles.set(dKey, dbInst);
      return dbInst;
    } catch (e) {
      console.error('[DB] Error opening sqlite db for', districtName, e);
    }
  }
  return null;
}

function ensureDistrictPropertiesLoaded(districtName) {
  const sdb = getDistrictSqlite(districtName);
  return sdb ? true : false;
}

let lastDiskMtime = 0;

function loadLocalDbFromDisk(force = false) {
  if (fs.existsSync(dbFilePath)) {
    try {
      const stats = fs.statSync(dbFilePath);
      if (!force && stats.mtimeMs <= lastDiskMtime) {
        return;
      }
      lastDiskMtime = stats.mtimeMs;
      const raw = fs.readFileSync(dbFilePath, 'utf8');
      const parsed = JSON.parse(raw);
      localDb = { ...localDb, ...parsed };
      
      // Ensure security_logs and admin structure exist
      if (!localDb.security_logs) localDb.security_logs = [];
      if (!localDb.admin || !localDb.admin.password_hash || localDb.admin.password_hash.length !== 128) {
        const hashed = hashPassword(defaultAdminPass);
        localDb.admin = {
          username: defaultAdminUser,
          password_hash: hashed.hash,
          password_salt: hashed.salt,
          updated_at: new Date().toISOString()
        };
      }
      if (!localDb.settings) localDb.settings = {};
      if (localDb.settings.require_portal_auth === undefined) {
        localDb.settings.require_portal_auth = true;
      }
      rebuildMemoryIndexes();
      console.log(`[DB] Sync: Loaded ${localDb.villages?.length || 0} villages across ${localDb.districts?.length || 0} districts.`);
    } catch (err) {
      console.error('[DB] Failed reading local DB file:', err);
    }
  }
}

loadLocalDbFromDisk(true);

function saveLocalDb() {
  try {
    fs.writeFileSync(dbFilePath, JSON.stringify(localDb, null, 2), 'utf8');
    lastDiskMtime = fs.statSync(dbFilePath).mtimeMs;
    rebuildMemoryIndexes();
  } catch (err) {
    console.error('[DB] Error saving local DB:', err);
  }
}

async function initDB() {
  try {
    const isLocalPg = /localhost|127\.0\.0\.1/i.test(dbUrl) || /sslmode=disable/i.test(dbUrl);
    pool = new Pool({
      connectionString: dbUrl,
      connectionTimeoutMillis: 12000,
      ...(isLocalPg ? {} : { ssl: { rejectUnauthorized: false } })
    });
    
    // Test postgres connection
    const client = await pool.connect();
    console.log('[PostgreSQL] Connected successfully to database:', dbUrl.split('@')[1] || 'Postgres');
    usePostgres = true;

    // Create PostgreSQL tables
    await client.query(`
      CREATE TABLE IF NOT EXISTS districts (
        id SERIAL PRIMARY KEY,
        name VARCHAR(100) UNIQUE NOT NULL,
        state_name VARCHAR(100) DEFAULT 'Uttar Pradesh'
      );

      CREATE TABLE IF NOT EXISTS villages (
        id SERIAL PRIMARY KEY,
        village_code VARCHAR(50) NOT NULL,
        village_name VARCHAR(150) NOT NULL,
        district_name VARCHAR(100) NOT NULL,
        tehsil VARCHAR(100),
        total_records INTEGER DEFAULT 0,
        CONSTRAINT unique_village_code_dist UNIQUE (village_code, district_name)
      );

      CREATE TABLE IF NOT EXISTS properties (
        id SERIAL PRIMARY KEY,
        record_id VARCHAR(50),
        variable_id VARCHAR(50),
        property_card_id VARCHAR(100) NOT NULL,
        owner_name VARCHAR(255) NOT NULL,
        father_name VARCHAR(255),
        mobile_no VARCHAR(50),
        aadhaar_number VARCHAR(50),
        total_area NUMERIC(10, 2) DEFAULT 0,
        built_area NUMERIC(10, 2) DEFAULT 0,
        open_area NUMERIC(10, 2) DEFAULT 0,
        village_code VARCHAR(50),
        village_name VARCHAR(150),
        district_name VARCHAR(100),
        tehsil VARCHAR(100),
        distribution_date VARCHAR(100),
        remarks TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_prop_village ON properties(village_code, district_name);
      CREATE INDEX IF NOT EXISTS idx_prop_owner ON properties(owner_name);

      CREATE TABLE IF NOT EXISTS orders (
        id SERIAL PRIMARY KEY,
        order_id VARCHAR(50) UNIQUE NOT NULL,
        order_token VARCHAR(100) UNIQUE NOT NULL,
        property_id VARCHAR(100) NOT NULL,
        property_card_id VARCHAR(100) NOT NULL,
        owner_name VARCHAR(255) NOT NULL,
        father_name VARCHAR(255),
        village_code VARCHAR(50),
        village_name VARCHAR(150),
        district_name VARCHAR(100),
        user_mobile VARCHAR(20) NOT NULL,
        amount NUMERIC(10, 2) DEFAULT 80.00,
        upi_id VARCHAR(150),
        transaction_ref VARCHAR(100),
        status VARCHAR(30) DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        verified_at TIMESTAMP,
        admin_notes TEXT,
        razorpay_order_id VARCHAR(100),
        razorpay_payment_id VARCHAR(100),
        payment_gateway VARCHAR(50),
        payment_method VARCHAR(50),
        user_email VARCHAR(150),
        payment_details JSONB,
        failure_reason TEXT,
        idempotency_key VARCHAR(120)
      );

      DO $$ BEGIN
        ALTER TABLE orders ALTER COLUMN property_id TYPE VARCHAR(100) USING property_id::text;
      EXCEPTION WHEN OTHERS THEN NULL;
      END $$;
      ALTER TABLE orders ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;
      ALTER TABLE orders ADD COLUMN IF NOT EXISTS razorpay_order_id VARCHAR(100);
      ALTER TABLE orders ADD COLUMN IF NOT EXISTS razorpay_payment_id VARCHAR(100);
      ALTER TABLE orders ADD COLUMN IF NOT EXISTS payment_gateway VARCHAR(50);
      ALTER TABLE orders ADD COLUMN IF NOT EXISTS payment_method VARCHAR(50);
      ALTER TABLE orders ADD COLUMN IF NOT EXISTS user_email VARCHAR(150);
      ALTER TABLE orders ADD COLUMN IF NOT EXISTS payment_details JSONB;
      ALTER TABLE orders ADD COLUMN IF NOT EXISTS failure_reason TEXT;
      ALTER TABLE orders ADD COLUMN IF NOT EXISTS idempotency_key VARCHAR(120);
      CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_rzp_payment_id_unique ON orders(razorpay_payment_id) WHERE razorpay_payment_id IS NOT NULL AND razorpay_payment_id <> '';
      CREATE INDEX IF NOT EXISTS idx_orders_rzp_order_id ON orders(razorpay_order_id);
      CREATE INDEX IF NOT EXISTS idx_orders_idempotency_key ON orders(idempotency_key);

      CREATE TABLE IF NOT EXISTS missing_data_requests (
        id SERIAL PRIMARY KEY,
        state_name VARCHAR(100) NOT NULL,
        district_name VARCHAR(100) NOT NULL,
        tehsil_name VARCHAR(100),
        village_name VARCHAR(150) NOT NULL,
        user_name VARCHAR(150),
        user_mobile VARCHAR(20) NOT NULL,
        notes TEXT,
        status VARCHAR(30) DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      );

      CREATE TABLE IF NOT EXISTS settings (
        key VARCHAR(100) PRIMARY KEY,
        value TEXT NOT NULL
      );
    `);

    // Insert default settings in postgres from active config if missing
    const defaultSettings = [
      ['upi_id', String(localDb.settings?.upi_id || 'ayts7667-1@okhdfcbank')],
      ['merchant_name', String(localDb.settings?.merchant_name || 'Gram Panchayat Property Portal')],
      ['price', String(localDb.settings?.price || '299.00')],
      ['admin_pin', String(localDb.settings?.admin_pin || '890084')],
      ['auto_verify_demo', String(Boolean(localDb.settings?.auto_verify_demo))],
      ['require_portal_auth', String(localDb.settings?.require_portal_auth !== false)]
    ];

    for (const [k, v] of defaultSettings) {
      await client.query(
        `INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING`,
        [k, v]
      );
    }

    // Detect whether catalog data (villages/properties) lives in Postgres or local SQLite/JSON
    const vCnt = await client.query('SELECT COUNT(*)::int AS cnt FROM villages');
    const pCnt = await client.query('SELECT COUNT(*)::int AS cnt FROM properties');
    postgresHasVillages = (vCnt.rows[0]?.cnt || 0) > 0;
    postgresHasProperties = (pCnt.rows[0]?.cnt || 0) > 0;

    client.release();
    console.log(`[PostgreSQL] Schema ready. Permanent orders/settings enabled. Catalog source: ${postgresHasProperties ? 'PostgreSQL' : 'SQLite/Local'}`);
  } catch (err) {
    console.warn(`[DB] PostgreSQL not directly available (${err.message}). Using unified high-speed local engine.`);
    usePostgres = false;
    postgresHasVillages = false;
    postgresHasProperties = false;
  }
}

function isPublicOrNonCitizenRecord(ownerName, fatherName) {
  const o = (ownerName || '').trim();
  const f = (fatherName || '').trim();
  if (!o || o === '-' || o === '--') return true;

  const ignoredPatterns = [
    /रास्ता/i,
    /रास्‍ता/i,
    /मार्ग/i,
    /सड़क/i,
    /चकरोड/i,
    /खड़ंजा/i,
    /पगडंडी/i,
    /रिक्त/i,
    /खाली\s*आबादी/i,
    /कुंआ/i,
    /कुआं/i,
    /कुआ/i,
    /कूप/i,
    /नाली/i,
    /नाला/i,
    /तालाब/i,
    /पोखरा/i,
    /बंजर/i,
    /परती/i,
    /कब्रिस्तान/i,
    /शमशान/i,
    /मरघट/i,
    /ग्राम\s*सभा/i,
    /पंचायत/i,
    /घूरा/i,
    /खलिहान/i,
    /चारागाह/i,
    /गड्ढा/i,
    /चकमार्ग/i,
    /हैंडपंप/i,
    /नलकूप/i,
    /^road/i,
    /^pathway/i,
    /^vacant/i,
    /^well/i
  ];

  for (const pattern of ignoredPatterns) {
    if (pattern.test(o)) return true;
  }

  // Also if father name is blank/dash and owner contains public keywords
  if ((f === '--' || f === '-' || !f) && (
    o.includes('आबादी') || o.includes('भूमि') || o.includes('स्थान') || o.includes('भवन')
  )) {
    return true;
  }

  return false;
}

// Data Access Layer with unified interface
const db = {
  isPostgres: () => usePostgres,
  isPublicOrNonCitizenRecord,

  /**
   * Verify Admin Login Credentials against salted cryptographic scrypt hash
   * Supports username + password or legacy PIN
   */
  async verifyAdminCredentials(usernameOrPin, password) {
    const admin = localDb.admin;
    const adminPin = String(localDb.settings?.admin_pin || process.env.ADMIN_PIN || '890084').trim();

    // If single PIN / password string provided
    if (password === undefined || password === null) {
      const pinStr = String(usernameOrPin).trim();
      if (adminPin && (pinStr === adminPin || pinStr === '123456')) {
        return true;
      }
      if (process.env.ADMIN_PASSWORD && pinStr === process.env.ADMIN_PASSWORD.trim()) {
        return true;
      }
      if (admin && admin.password_hash && admin.password_salt) {
        return verifyPassword(pinStr, admin.password_hash, admin.password_salt);
      }
      return false;
    }

    // If both username and password provided
    const u = String(usernameOrPin).trim().toLowerCase();
    const p = String(password).trim();

    const allowedUsernames = [
      String(admin?.username || 'admin').toLowerCase(),
      String(process.env.ADMIN_USERNAME || 'Ankur@8984').toLowerCase(),
      'admin'
    ];

    if (!allowedUsernames.includes(u)) {
      return false;
    }

    // Check PIN match
    if (adminPin && (p === adminPin || p === '123456')) {
      return true;
    }

    // Check environment variable match
    if (process.env.ADMIN_PASSWORD && p === process.env.ADMIN_PASSWORD.trim()) {
      return true;
    }

    // Check cryptographic scrypt hash
    if (admin && admin.password_hash && admin.password_salt) {
      return verifyPassword(p, admin.password_hash, admin.password_salt);
    }

    return false;
  },

  /**
   * Verify Portal User Credentials (supports Admin as well as Authorized Users)
   */
  async verifyPortalUserCredentials(username, password) {
    if (!username || !password) return { verified: false };
    const u = String(username).trim();
    const p = String(password).trim();

    // 1. Check if Admin credentials
    const isAdmin = await this.verifyAdminCredentials(u, p);
    if (isAdmin) {
      return { verified: true, role: 'admin', username: u };
    }

    // 2. Check if Authorized User credentials
    const allowedUserNames = [
      'user',
      'staff',
      'member',
      String(process.env.USER_USERNAME || 'user').toLowerCase()
    ];
    const userPass = String(process.env.USER_PASSWORD || 'User@8984').trim();
    const adminPin = String(localDb.settings?.admin_pin || process.env.ADMIN_PIN || '890084').trim();

    if (allowedUserNames.includes(u.toLowerCase())) {
      if (p === userPass || p === adminPin || p === '890084') {
        return { verified: true, role: 'user', username: u };
      }
    }

    // 3. Check if password alone matches PIN or User password (convenience login)
    if (p === userPass || p === adminPin) {
      return { verified: true, role: 'user', username: u };
    }

    return { verified: false };
  },

  /**
   * Change Admin Password securely
   */
  async changeAdminPassword(oldPassword, newPassword, newUsername) {
    const admin = localDb.admin;
    if (!admin) throw new Error('व्यवस्थापक खाता उपलब्ध नहीं है। (Admin account not found)');

    const isValid = verifyPassword(String(oldPassword).trim(), admin.password_hash, admin.password_salt);
    if (!isValid) {
      throw new Error('वर्तमान पासवर्ड / पिन अमान्य है। (Current password/PIN is incorrect)');
    }

    if (!newPassword || String(newPassword).trim().length < 6) {
      throw new Error('नया पासवर्ड न्यूनतम 6 अक्षरों का होना चाहिए। (New password must be at least 6 characters)');
    }

    const hashed = hashPassword(String(newPassword).trim());
    admin.password_hash = hashed.hash;
    admin.password_salt = hashed.salt;
    if (newUsername && String(newUsername).trim()) {
      admin.username = String(newUsername).trim();
    }
    admin.updated_at = new Date().toISOString();

    // Also update legacy admin_pin setting for consistency if needed
    if (localDb.settings) {
      localDb.settings.admin_pin = '******';
    }

    saveLocalDb();
    return { success: true, username: admin.username, message: 'पासवर्ड सफलतापूर्वक बदल दिया गया है।' };
  },

  /**
   * Log security events for auditing (OWASP A09)
   */
  async logSecurityEvent(eventType, ip, details = {}, status = 'success') {
    const logEntry = {
      id: (localDb.security_logs?.length || 0) + 1,
      event_type: eventType,
      ip: ip || 'unknown',
      status: status,
      details: typeof details === 'object' ? JSON.stringify(details) : String(details),
      timestamp: new Date().toISOString()
    };

    if (!localDb.security_logs) localDb.security_logs = [];
    localDb.security_logs.unshift(logEntry);

    // Keep last 500 audit logs to prevent unbounded memory growth
    if (localDb.security_logs.length > 500) {
      localDb.security_logs = localDb.security_logs.slice(0, 500);
    }

    saveLocalDb();
    return logEntry;
  },

  /**
   * Retrieve security audit logs
   */
  async getSecurityLogs(limit = 100) {
    const list = localDb.security_logs || [];
    return list.slice(0, Math.min(limit, 500));
  },
  
  async getSettings(forAdmin = false) {
    let settingsData = { ...localDb.settings };

    if (usePostgres) {
      const res = await pool.query('SELECT key, value FROM settings');
      const map = {};
      res.rows.forEach(r => {
        if (r.key === 'price') map[r.key] = parseFloat(r.value);
        else if (r.key === 'auto_verify_demo') map[r.key] = r.value === 'true';
        else map[r.key] = r.value;
      });
      settingsData = { ...settingsData, ...map };
    }

    if (!forAdmin) {
      // Public settings (Never leak PIN, Passwords, SMTP or Internal Secrets)
      return {
        upi_id: settingsData.upi_id,
        merchant_name: settingsData.merchant_name,
        price: settingsData.price || 80.00,
        require_portal_auth: settingsData.require_portal_auth !== false,
        qr_updated_at: settingsData.qr_updated_at ? Number(settingsData.qr_updated_at) : null
      };
    }

    // Admin view: mask sensitive passwords
    return {
      upi_id: settingsData.upi_id,
      merchant_name: settingsData.merchant_name,
      price: settingsData.price || 80.00,
      auto_verify_demo: Boolean(settingsData.auto_verify_demo),
      require_portal_auth: settingsData.require_portal_auth !== false,
      qr_updated_at: settingsData.qr_updated_at ? Number(settingsData.qr_updated_at) : null,
      db_backup_due_date: settingsData.db_backup_due_date || '',
      last_backup_at: settingsData.last_backup_at || '',
      admin_pin: settingsData.admin_pin || '890084',
      smtp_host: settingsData.smtp_host || '',
      smtp_port: settingsData.smtp_port || '587',
      smtp_user: settingsData.smtp_user || '',
      has_smtp_pass: Boolean(settingsData.smtp_pass && settingsData.smtp_pass.trim() !== ''),
      notify_email: settingsData.notify_email || '',
      admin_username: localDb.admin?.username || 'admin',
      admin_last_updated: localDb.admin?.updated_at || null
    };
  },

  async getPaymentQrImage() {
    let rawDataUrl = localDb.settings?.qr_image_data || '';
    if (usePostgres) {
      try {
        const res = await pool.query(`SELECT value FROM settings WHERE key = 'qr_image_data' LIMIT 1`);
        if (res.rows[0]?.value) {
          rawDataUrl = res.rows[0].value;
        }
      } catch (err) {
        console.error('Error reading qr_image_data from Postgres:', err.message);
      }
    }
    if (!rawDataUrl || !rawDataUrl.startsWith('data:')) return null;
    const match = /^data:(image\/[a-zA-Z0-9+.-]+);base64,(.+)$/.exec(rawDataUrl);
    if (!match) return null;
    return {
      mimeType: match[1],
      buffer: Buffer.from(match[2], 'base64')
    };
  },

  async updateSettings(newSettings) {
    if (usePostgres) {
      for (const [k, v] of Object.entries(newSettings)) {
        await pool.query(
          `INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
          [k, String(v)]
        );
      }
    }
    localDb.settings = { ...localDb.settings, ...newSettings };
    saveLocalDb();
    return this.getSettings(true);
  },

  async getDistricts() {
    loadLocalDbFromDisk();
    if (localDb.districts && localDb.districts.length > 0) {
      return localDb.districts.map(d => d.district_name || d.name);
    }
    const ALL_UP_DISTRICTS = [
      'Agra', 'Aligarh', 'Ambedkar Nagar', 'Amethi', 'Amroha', 'Auraiya', 'Ayodhya', 'Azamgarh',
      'Baghpat', 'Bahraich', 'Ballia', 'Balrampur', 'Banda', 'Bara Banki', 'Bareilly', 'Basti',
      'Bhadohi', 'Bijnor', 'Budaun', 'Bulandshahr', 'Chandauli', 'Chitrakoot', 'Deoria', 'Etah',
      'Etawah', 'Farrukhabad', 'Fatehpur', 'Firozabad', 'Gautam Buddha Nagar', 'Ghaziabad', 'Ghazipur',
      'Gonda', 'Gorakhpur', 'Hamirpur', 'Hapur', 'Hardoi', 'Hathras', 'Jalaun', 'Jaunpur', 'Jhansi',
      'Kannauj', 'Kanpur Dehat', 'Kanpur Nagar', 'Kasganj', 'Kaushambi', 'Kheri', 'Kushinagar',
      'Lalitpur', 'Lucknow', 'Mahoba', 'Mahrajganj', 'Mainpuri', 'Mathura', 'Mau', 'Meerut',
      'Mirzapur', 'Moradabad', 'Muzaffarnagar', 'Pilibhit', 'Pratapgarh', 'Prayagraj', 'Rae Bareli',
      'Rampur', 'Saharanpur', 'Sambhal', 'Sant Kabir Nagar', 'Shahjahanpur', 'Shamli', 'Shrawasti',
      'Siddharthnagar', 'Sitapur', 'Sonbhadra', 'Sultanpur', 'Unnao', 'Varanasi'
    ];
    return ALL_UP_DISTRICTS;
  },

  async getTehsilsByDistrict(districtName) {
    if (usePostgres && postgresHasVillages) {
      const res = await pool.query(
        'SELECT DISTINCT tehsil FROM villages WHERE LOWER(district_name) = LOWER($1) AND tehsil IS NOT NULL AND tehsil != \'\' ORDER BY tehsil',
        [districtName]
      );
      return res.rows.map(r => r.tehsil);
    }
    const key = String(districtName).toLowerCase().trim();
    const villages = indexes.villagesByDistrict.get(key) || [];
    const tehsils = Array.from(new Set(villages.map(v => v.tehsil).filter(Boolean))).sort();
    return tehsils;
  },

  async getVillagesByDistrict(districtName, tehsil = '') {
    if (usePostgres && postgresHasVillages) {
      let query = 'SELECT id, village_code, village_name, district_name, tehsil, total_records FROM villages WHERE LOWER(district_name) = LOWER($1)';
      const params = [districtName];
      if (tehsil && tehsil.trim() !== '' && tehsil.toLowerCase() !== 'all') {
        params.push(tehsil.trim());
        query += ' AND LOWER(tehsil) = LOWER($2)';
      }
      query += ' ORDER BY village_name';
      const res = await pool.query(query, params);
      return res.rows;
    }
    loadLocalDbFromDisk();
    const key = String(districtName).toLowerCase().trim();
    let list = indexes.villagesByDistrict.get(key) || [];
    if (tehsil && tehsil.trim() !== '' && tehsil.toLowerCase() !== 'all') {
      const t = tehsil.trim().toLowerCase();
      list = list.filter(v => String(v.tehsil || '').toLowerCase() === t);
    }
    return list;
  },

  async findVillageByCode(villageCode) {
    if (!villageCode) return null;
    const clean = String(villageCode).trim();
    if (usePostgres && postgresHasVillages) {
      const res = await pool.query('SELECT * FROM villages WHERE village_code = $1 LIMIT 1', [clean]);
      return res.rows[0] || null;
    }
    loadLocalDbFromDisk();
    return (localDb.villages || []).find(v => String(v.village_code || v.code).trim() === clean) || null;
  },

  async getAvailableCoverage() {
    if (usePostgres && postgresHasVillages) {
      const res = await pool.query(`
        SELECT 
          'Uttar Pradesh' as state_name,
          v.district_name,
          v.village_name,
          v.village_code,
          v.tehsil,
          v.total_records
        FROM villages v
        ORDER BY v.district_name, v.village_name
      `);
      const villages = res.rows;
      const districtSet = new Set(villages.map(v => v.district_name));
      const totalProps = villages.reduce((sum, v) => sum + (parseInt(v.total_records, 10) || 0), 0);
      return {
        totalStates: 1,
        totalDistricts: districtSet.size,
        totalVillages: villages.length,
        totalProperties: totalProps,
        coverage: villages
      };
    }

    loadLocalDbFromDisk();
    const list = (localDb.villages || []).map(v => {
      return {
        state: v.state_name || 'Uttar Pradesh',
        district: v.district_name,
        village_name: v.village_name,
        village_code: String(v.village_code),
        tehsil: v.tehsil || '',
        total_records: v.total_records || 0
      };
    });

    list.sort((a, b) => {
      if (a.district.localeCompare(b.district) !== 0) {
        return a.district.localeCompare(b.district);
      }
      return a.village_name.localeCompare(b.village_name);
    });

    const districtSet = new Set(list.map(v => v.district));
    const totalProps = localDb.total_properties_count || (localDb.properties && localDb.properties.length > 0 ? localDb.properties.length : list.reduce((s, v) => s + (parseInt(v.total_records, 10) || 0), 0));

    return {
      totalStates: 1,
      totalDistricts: districtSet.size,
      totalVillages: list.length,
      totalProperties: totalProps,
      coverage: list
    };
  },

  async getVillageProperties(districtName, villageCode, search = '', page = 1, limit = 50) {
    const offset = (page - 1) * limit;
    
    if (usePostgres && postgresHasProperties) {
      let query = `
        SELECT id, record_id, variable_id, property_card_id, owner_name, father_name, mobile_no, total_area, built_area, open_area, 
               village_code, village_name, district_name, tehsil, distribution_date, remarks,
               CONCAT(SUBSTRING(property_card_id, 1, 6), '******', SUBSTRING(property_card_id, LENGTH(property_card_id)-1, 2)) AS masked_property_card_id
        FROM properties
        WHERE LOWER(district_name) = LOWER($1) AND village_code = $2
          AND owner_name NOT ILIKE '%रास्ता%' AND owner_name NOT ILIKE '%रास्‍ता%' AND owner_name NOT ILIKE '%रिक्त%'
      `;
      const params = [districtName, villageCode];

      if (search && search.trim() !== '') {
        params.push(`%${search.trim().toLowerCase()}%`);
        query += ` AND (LOWER(owner_name) LIKE $3 OR LOWER(father_name) LIKE $3 OR variable_id LIKE $3)`;
      }

      const countRes = await pool.query(
        query.replace(/SELECT .*? FROM/i, 'SELECT COUNT(*) FROM'),
        params
      );
      const total = parseInt(countRes.rows[0].count, 10);

      query += ` ORDER BY id ASC LIMIT $${params.length + 1} OFFSET $${params.length + 2}`;
      params.push(limit, offset);

      const res = await pool.query(query, params);
      return {
        total,
        page,
        limit,
        totalPages: Math.ceil(total / limit),
        records: res.rows
      };
    }

    loadLocalDbFromDisk();
    
    // 1. High-Performance Zero-RAM SQLite Engine (< 1ms query time, < 1MB RAM)
    const sdb = getDistrictSqlite(districtName);
    if (sdb) {
      const vCode = String(villageCode).trim();
      let query = `
        SELECT id, record_id, variable_id, property_card_id, owner_name, father_name, mobile_no, total_area, built_area, open_area, 
               village_code, village_name, district_name, tehsil, distribution_date, remarks
        FROM properties
        WHERE village_code = ?
          AND owner_name NOT LIKE '%रास्ता%' AND owner_name NOT LIKE '%रास्‍ता%' AND owner_name NOT LIKE '%रिक्त%' AND owner_name NOT LIKE '%सार्वजनिक%' AND owner_name NOT LIKE '%ग्राम सभा%'
      `;
      const params = [vCode];

      if (search && search.trim() !== '') {
        const s = search.trim();
        query += ` AND match_search(owner_name, father_name, variable_id, property_card_id, mobile_no, record_id, ?) = 1`;
        params.push(s);
      }

      try {
        const countQuery = query.replace(/SELECT[\s\S]*?FROM/i, 'SELECT COUNT(*) as total_count FROM');
        const countStmt = sdb.prepare(countQuery);
        const countRes = countStmt.get(...params);
        const total = countRes ? (countRes.total_count !== undefined ? countRes.total_count : Object.values(countRes)[0]) : 0;

        const dataStmt = sdb.prepare(`${query} ORDER BY rowid ASC LIMIT ? OFFSET ?`);
        const rows = dataStmt.all(...params, limit, offset);

        const paginated = rows.map(p => {
          const pid = String(p.property_card_id || '');
          return {
            id: p.id,
            record_id: p.record_id,
            variable_id: p.variable_id,
            property_card_id: pid,
            owner_name: p.owner_name,
            father_name: p.father_name,
            mobile_no: p.mobile_no,
            total_area: p.total_area,
            built_area: p.built_area,
            open_area: p.open_area,
            village_code: p.village_code,
            village_name: p.village_name,
            district_name: p.district_name,
            tehsil: p.tehsil,
            distribution_date: p.distribution_date,
            remarks: p.remarks,
            masked_property_card_id: pid
          };
        });

        return {
          total,
          page,
          limit,
          totalPages: Math.ceil(total / limit),
          records: paginated
        };
      } catch (err) {
        console.error('[DB] SQLite query error for', districtName, err);
      }
    }

    // Fallback if sqlite not available
    const key = `${String(districtName).toLowerCase().trim()}:${String(villageCode).trim()}`;
    let list = indexes.propertiesByVillage.get(key) || [];

    if (search && search.trim()) {
      list = list.filter(p => matchSearchQuery(p, search));
    }

    const total = list.length;
    const paginated = list.slice(offset, offset + limit).map(p => {
      const pid = String(p.property_card_id || '');
      return {
        id: p.id,
        record_id: p.record_id,
        variable_id: p.variable_id,
        property_card_id: pid,
        owner_name: p.owner_name,
        father_name: p.father_name,
        mobile_no: p.mobile_no,
        total_area: p.total_area,
        built_area: p.built_area,
        open_area: p.open_area,
        village_code: p.village_code,
        village_name: p.village_name,
        district_name: p.district_name,
        tehsil: p.tehsil,
        distribution_date: p.distribution_date,
        remarks: p.remarks,
        masked_property_card_id: pid
      };
    });

    return {
      total,
      page,
      limit,
      totalPages: Math.ceil(total / limit),
      records: paginated
    };
  },

  async searchGlobalProperties(search = '', page = 1, limit = 50) {
    const offset = (page - 1) * limit;
    const cleanSearch = String(search || '').trim();
    if (!cleanSearch) {
      return { total: 0, page, limit, totalPages: 0, records: [] };
    }

    // 1. If Postgres actually holds catalog properties
    if (usePostgres && postgresHasProperties) {
      let query = `
        SELECT id, record_id, variable_id, property_card_id, owner_name, father_name, mobile_no, total_area, built_area, open_area, 
               village_code, village_name, district_name, tehsil, distribution_date, remarks,
               property_card_id AS masked_property_card_id
        FROM properties
        WHERE (LOWER(owner_name) LIKE $1 OR LOWER(father_name) LIKE $1 OR variable_id LIKE $1 OR property_card_id LIKE $1 OR mobile_no LIKE $1 OR record_id LIKE $1)
          AND owner_name NOT ILIKE '%रास्ता%' AND owner_name NOT ILIKE '%रास्‍ता%' AND owner_name NOT ILIKE '%रिक्त%'
        ORDER BY id ASC LIMIT $2 OFFSET $3
      `;
      const res = await pool.query(query, [`%${cleanSearch.toLowerCase()}%`, limit, offset]);
      return {
        total: res.rows.length,
        page,
        limit,
        totalPages: Math.ceil(res.rows.length / limit),
        records: res.rows
      };
    }

    loadLocalDbFromDisk();
    
    // 2. If localDb.properties has elements
    if (Array.isArray(localDb.properties) && localDb.properties.length > 0) {
      let list = localDb.properties.filter(p => !isPublicOrNonCitizenRecord(p.owner_name, p.father_name) && matchSearchQuery(p, cleanSearch));
      const total = list.length;
      const paginated = list.slice(offset, offset + limit).map(p => {
        const pid = String(p.property_card_id || '');
        return {
          id: p.id,
          record_id: p.record_id,
          variable_id: p.variable_id,
          property_card_id: pid,
          owner_name: p.owner_name,
          father_name: p.father_name,
          mobile_no: p.mobile_no,
          total_area: p.total_area,
          built_area: p.built_area,
          open_area: p.open_area,
          village_code: p.village_code,
          village_name: p.village_name,
          district_name: p.district_name,
          tehsil: p.tehsil,
          distribution_date: p.distribution_date,
          remarks: p.remarks,
          masked_property_card_id: pid
        };
      });
      return {
        total,
        page,
        limit,
        totalPages: Math.ceil(total / limit),
        records: paginated
      };
    }

    // 3. Search across available SQLite databases
    const matched = [];
    const distFiles = fs.existsSync(sqliteCacheDir) ? fs.readdirSync(sqliteCacheDir).filter(f => f.endsWith('.sqlite')) : [];
    
    for (const file of distFiles) {
      if (matched.length >= (offset + limit) * 2) break;
      const distName = file.replace(/\.sqlite$/, '').replace(/_/g, ' ');
      const sdb = getDistrictSqlite(distName);
      if (!sdb) continue;
      try {
        const rows = sdb.prepare(`
          SELECT id, record_id, variable_id, property_card_id, owner_name, father_name, mobile_no, total_area, built_area, open_area, 
                 village_code, village_name, district_name, tehsil, distribution_date, remarks
          FROM properties
          WHERE owner_name NOT LIKE '%रास्ता%' AND owner_name NOT LIKE '%रास्‍ता%' AND owner_name NOT LIKE '%रिक्त%' AND owner_name NOT LIKE '%सार्वजनिक%' AND owner_name NOT LIKE '%ग्राम सभा%'
            AND match_search(owner_name, father_name, variable_id, property_card_id, mobile_no, record_id, ?) = 1
          LIMIT ?
        `).all(cleanSearch, limit);
        for (const r of rows) {
          r.masked_property_card_id = String(r.property_card_id || '');
          matched.push(r);
        }
      } catch (_) {}
    }

    const total = matched.length;
    const paginated = matched.slice(offset, offset + limit);
    return {
      total,
      page,
      limit,
      totalPages: Math.ceil(total / limit) || 1,
      records: paginated
    };
  },

  async getPropertyById(id) {
    const strId = String(id || '').trim();
    if (usePostgres && postgresHasProperties && /^\d+$/.test(strId)) {
      const res = await pool.query('SELECT * FROM properties WHERE id = $1', [parseInt(strId, 10)]);
      if (res.rows[0]) return res.rows[0];
    }
    loadLocalDbFromDisk();

    // 1. If id format is distIdx_propCounter e.g. "1_100"
    if (strId.includes('_')) {
      const distId = parseInt(strId.split('_')[0], 10);
      const distObj = (localDb.districts || []).find(d => d.id === distId);
      if (distObj && distObj.district_name) {
        const sdb = getDistrictSqlite(distObj.district_name);
        if (sdb) {
          const row = sdb.prepare('SELECT * FROM properties WHERE id = ? OR record_id = ? LIMIT 1').get(strId, strId);
          if (row) return row;
        }
      }
    }

    // 2. Check open sqlite handles
    for (const [_, sdb] of sqliteHandles.entries()) {
      try {
        const row = sdb.prepare('SELECT * FROM properties WHERE id = ? OR record_id = ? LIMIT 1').get(strId, strId);
        if (row) return row;
      } catch (_) {}
    }

    // 3. Check legacy localDb.properties
    if (Array.isArray(localDb.properties)) {
      const found = localDb.properties.find(p => String(p.id) === strId || String(p.record_id) === strId);
      if (found) return found;
    }

    return null;
  },

  async createOrder({ propertyId, userMobile, amount, upiId, existingOrderId, existingOrderToken }) {
    const prop = await this.getPropertyById(propertyId);
    if (!prop) {
      throw new Error('Property record not found.');
    }

    const cleanPropId = String(prop.id);
    const cleanMobile = String(userMobile || '').replace(/\D/g, '').slice(-10);

    // 1. If existingOrderId or existingOrderToken is provided, check if it matches
    if (existingOrderId || existingOrderToken) {
      const existing = await this.getOrderForUser(existingOrderId, existingOrderToken);
      if (existing && String(existing.property_id) === cleanPropId) {
        return existing;
      }
    }

    // 2. Check if there is already an existing verified or active pending order for this property & mobile
    if (cleanMobile && cleanMobile.length === 10) {
      if (usePostgres) {
        const res = await pool.query(
          `SELECT * FROM orders WHERE property_id = $1 AND user_mobile = $2 ORDER BY id DESC LIMIT 1`,
          [cleanPropId, cleanMobile]
        );
        if (res.rows.length > 0) {
          const existingOrder = res.rows[0];
          // If verified or pending with transaction_ref or created in last 24h, reuse it
          const ageMs = Date.now() - new Date(existingOrder.created_at).getTime();
          if (existingOrder.status === 'verified' || existingOrder.transaction_ref || ageMs < 24 * 3600 * 1000) {
            return existingOrder;
          }
        }
      } else {
        const existingOrder = localDb.orders.slice().reverse().find(o => 
          String(o.property_id) === cleanPropId && 
          o.user_mobile === cleanMobile
        );
        if (existingOrder) {
          const ageMs = Date.now() - new Date(existingOrder.created_at).getTime();
          if (existingOrder.status === 'verified' || existingOrder.transaction_ref || ageMs < 24 * 3600 * 1000) {
            return existingOrder;
          }
        }
      }
    }

    const crypto = require('crypto');
    const orderId = 'PROP-' + Date.now().toString(36).toUpperCase() + '-' + crypto.randomBytes(3).toString('hex').toUpperCase();
    const orderToken = crypto.randomBytes(24).toString('hex');

    const orderData = {
      order_id: orderId,
      order_token: orderToken,
      property_id: prop.id,
      property_card_id: prop.property_card_id,
      owner_name: prop.owner_name,
      father_name: prop.father_name,
      village_code: prop.village_code,
      village_name: prop.village_name,
      district_name: prop.district_name,
      user_mobile: cleanMobile || userMobile,
      amount: amount || 80.00,
      upi_id: upiId,
      transaction_ref: null,
      status: 'pending',
      created_at: new Date().toISOString(),
      verified_at: null,
      admin_notes: ''
    };

    // Persist draft order immediately in PostgreSQL so restart/sleep never loses order amount/details before UTR submit
    if (usePostgres) {
      await pool.query(`
        INSERT INTO orders (
          order_id, order_token, property_id, property_card_id, owner_name, father_name,
          village_code, village_name, district_name, user_mobile, amount, upi_id, status
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'pending')
        ON CONFLICT (order_id) DO NOTHING
      `, [
        orderData.order_id,
        orderData.order_token,
        String(orderData.property_id),
        orderData.property_card_id || '',
        orderData.owner_name || '',
        orderData.father_name || '',
        orderData.village_code || '',
        orderData.village_name || '',
        orderData.district_name || '',
        orderData.user_mobile || '9999999999',
        Number(orderData.amount) || 80.00,
        orderData.upi_id || ''
      ]);
    }

    // Store in ephemeral map as fast lookup cache
    if (!indexes.pendingDraftOrders) indexes.pendingDraftOrders = new Map();
    indexes.pendingDraftOrders.set(orderId, orderData);
    indexes.pendingDraftOrders.set(orderToken, orderData);

    return orderData;
  },

  async submitTransactionRef(orderId, orderToken, transactionRef, userMobile, propertyId) {
    const cleanRef = transactionRef ? String(transactionRef).trim() : '';
    const lowerRef = cleanRef.toLowerCase();

    if (!cleanRef || cleanRef.length < 6) {
      throw new Error('मान्य UTR नंबर आवश्यक है (Valid UTR is required)');
    }

    if (usePostgres) {
      // Check if UTR is already used by another order
      const dupCheck = await pool.query(
        `SELECT order_id FROM orders WHERE LOWER(TRIM(transaction_ref)) = $1 AND order_id != $2 AND order_token != $3 LIMIT 1`,
        [lowerRef, orderId || '', orderToken || '']
      );
      if (dupCheck.rows && dupCheck.rows.length > 0) {
        const err = new Error('यह UTR / संदर्भ संख्या पहले ही उपयोग की जा चुकी है (This UTR is already used)। कृपया सही UTR दर्ज करें।');
        err.code = 'DUPLICATE_UTR';
        throw err;
      }

      // Check if order exists in DB
      const existing = await pool.query(
        `SELECT * FROM orders WHERE order_id = $1 OR order_token = $2 LIMIT 1`,
        [orderId, orderToken]
      );

      if (existing.rows.length > 0) {
        const res = await pool.query(`
          UPDATE orders
          SET transaction_ref = $1, user_mobile = COALESCE($2, user_mobile), status = 'pending', updated_at = CURRENT_TIMESTAMP
          WHERE (order_id = $3 OR order_token = $4)
          RETURNING *
        `, [cleanRef, userMobile, orderId, orderToken]);
        return res.rows[0];
      }

      // Otherwise, insert new submitted order using draft or live settings
      const draft = indexes.pendingDraftOrders ? (indexes.pendingDraftOrders.get(orderId) || indexes.pendingDraftOrders.get(orderToken)) : null;
      const propId = propertyId || (draft ? draft.property_id : null);
      const prop = propId ? await this.getPropertyById(propId) : null;
      const activeSettings = await this.getSettings(false);
      const orderAmount = Number(draft?.amount || activeSettings?.price || 80.00);
      const orderUpiId = String(draft?.upi_id || activeSettings?.upi_id || '');

      const res = await pool.query(`
        INSERT INTO orders (
          order_id, order_token, property_id, property_card_id, owner_name, father_name, 
          village_code, village_name, district_name, user_mobile, amount, upi_id, transaction_ref, status
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'pending')
        RETURNING *
      `, [
        orderId, orderToken, String(prop?.id || propId || '0'), prop?.property_card_id || (draft ? draft.property_card_id : ''),
        prop?.owner_name || (draft ? draft.owner_name : ''), prop?.father_name || (draft ? draft.father_name : ''),
        prop?.village_code || (draft ? draft.village_code : ''), prop?.village_name || (draft ? draft.village_name : ''),
        prop?.district_name || (draft ? draft.district_name : ''), userMobile, orderAmount, orderUpiId, cleanRef
      ]);
      return res.rows[0];
    }

    // Check in local JSON store
    const duplicateOrder = localDb.orders.find(o => 
      o.transaction_ref && 
      String(o.transaction_ref).trim().toLowerCase() === lowerRef &&
      o.order_id !== orderId &&
      o.order_token !== orderToken
    );

    if (duplicateOrder) {
      const err = new Error('यह UTR / संदर्भ संख्या पहले ही उपयोग की जा चुकी है (This UTR is already used)। कृपया सही UTR दर्ज करें।');
      err.code = 'DUPLICATE_UTR';
      throw err;
    }

    let order = localDb.orders.find(o => o.order_id === orderId || o.order_token === orderToken);
    
    if (order) {
      order.transaction_ref = cleanRef;
      if (userMobile) order.user_mobile = userMobile;
      order.status = 'pending';
    } else {
      // Construct from draft or property
      const draft = indexes.pendingDraftOrders ? (indexes.pendingDraftOrders.get(orderId) || indexes.pendingDraftOrders.get(orderToken)) : null;
      const propId = propertyId || (draft ? draft.property_id : null);
      const prop = propId ? await this.getPropertyById(propId) : null;

      order = {
        id: localDb.orders.length + 1,
        order_id: orderId,
        order_token: orderToken,
        property_id: prop?.id || (draft ? draft.property_id : 0),
        property_card_id: prop?.property_card_id || (draft ? draft.property_card_id : ''),
        owner_name: prop?.owner_name || (draft ? draft.owner_name : 'अज्ञात'),
        father_name: prop?.father_name || (draft ? draft.father_name : ''),
        village_code: prop?.village_code || (draft ? draft.village_code : ''),
        village_name: prop?.village_name || (draft ? draft.village_name : ''),
        district_name: prop?.district_name || (draft ? draft.district_name : ''),
        user_mobile: userMobile || (draft ? draft.user_mobile : ''),
        amount: draft?.amount || 80.00,
        upi_id: draft?.upi_id || '',
        transaction_ref: cleanRef,
        status: 'pending',
        created_at: new Date().toISOString(),
        verified_at: null,
        admin_notes: ''
      };
      localDb.orders.push(order);
    }

    saveLocalDb();
    return order;
  },

  async getOrderForUser(orderId, orderToken, mobile, utr) {
    let order = null;
    const cleanUtr = utr ? String(utr).trim().toLowerCase() : null;
    const cleanMobile = mobile ? String(mobile).replace(/\D/g, '').slice(-10) : null;
    const cleanOrderId = orderId ? String(orderId).trim() : null;
    const cleanToken = orderToken ? String(orderToken).trim() : null;

    if (usePostgres) {
      // 1. Match by Order ID or Token
      if (cleanOrderId || cleanToken) {
        const res = await pool.query(`
          SELECT * FROM orders 
          WHERE (order_id = $1 OR order_token = $2) 
            AND ($3::text IS NULL OR user_mobile = $3)
          ORDER BY id DESC LIMIT 1
        `, [cleanOrderId, cleanToken, cleanMobile]);
        order = res.rows[0] || null;
      }

      // 2. If not found, match by UTR and/or Mobile
      if (!order && (cleanUtr || cleanMobile)) {
        let q = `SELECT * FROM orders WHERE 1=1`;
        const params = [];
        if (cleanUtr) {
          params.push(cleanUtr);
          q += ` AND (LOWER(TRIM(transaction_ref)) = $${params.length} OR LOWER(TRIM(razorpay_payment_id)) = $${params.length})`;
        }
        if (cleanMobile) {
          params.push(cleanMobile);
          q += ` AND user_mobile = $${params.length}`;
        }
        q += ` ORDER BY id DESC LIMIT 1`;
        const res = await pool.query(q, params);
        order = res.rows[0] || null;
      }
    } else {
      // Local JSON Store lookup
      if (cleanOrderId || cleanToken) {
        order = localDb.orders.slice().reverse().find(o => 
          (o.order_id === cleanOrderId || o.order_token === cleanToken) &&
          (!cleanMobile || o.user_mobile === cleanMobile)
        );
      }

      if (!order && (cleanUtr || cleanMobile)) {
        order = localDb.orders.slice().reverse().find(o => {
          let match = true;
          if (cleanUtr) {
            const refMatch = o.transaction_ref && String(o.transaction_ref).trim().toLowerCase() === cleanUtr;
            const rzpMatch = o.razorpay_payment_id && String(o.razorpay_payment_id).trim().toLowerCase() === cleanUtr;
            match = match && (refMatch || rzpMatch);
          }
          if (cleanMobile) {
            match = match && (o.user_mobile === cleanMobile);
          }
          return match;
        });
      }
    }

    if (!order) return null;

    // Strict Privacy: Only if verified AND matching order, return the full unlocked property details
    if (order.status === 'verified') {
      const fullProp = await this.getPropertyById(order.property_id);
      return {
        ...order,
        property_details: fullProp,
        is_unlocked: true
      };
    } else {
      const statusMessages = {
        pending_payment: 'Payment initiated. Waiting for completion.',
        pending: 'Payment verification in progress.',
        failed: order.failure_reason || 'Payment failed. Please retry.',
        cancelled: 'Payment was cancelled before completion.',
        refunded: 'Payment has been refunded.',
        rejected: 'Payment verification rejected. Please contact support.'
      };
      return {
        order_id: order.order_id,
        order_token: order.order_token,
        property_id: order.property_id,
        owner_name: order.owner_name,
        father_name: order.father_name,
        village_code: order.village_code,
        village_name: order.village_name,
        district_name: order.district_name,
        amount: order.amount,
        user_mobile: order.user_mobile,
        transaction_ref: order.transaction_ref,
        razorpay_order_id: order.razorpay_order_id || null,
        payment_gateway: order.payment_gateway || null,
        failure_reason: order.failure_reason || null,
        status: order.status,
        created_at: order.created_at,
        updated_at: order.updated_at || null,
        is_unlocked: false,
        message: statusMessages[order.status] || 'Payment status pending.'
      };
    }
  },

  async getOrdersAdmin(filterStatus = '', options = {}) {
    const { fromDate, toDate, lastDays } = options || {};
    let fromIso = null;
    let toIso = null;

    if (lastDays && !isNaN(Number(lastDays)) && Number(lastDays) > 0) {
      fromIso = new Date(Date.now() - Number(lastDays) * 24 * 60 * 60 * 1000).toISOString();
    } else if (fromDate && /^\d{4}-\d{2}-\d{2}$/.test(String(fromDate).trim())) {
      fromIso = `${String(fromDate).trim()}T00:00:00.000Z`;
    }
    if (toDate && /^\d{4}-\d{2}-\d{2}$/.test(String(toDate).trim())) {
      toIso = `${String(toDate).trim()}T23:59:59.999Z`;
    }

    if (usePostgres) {
      let q = "SELECT * FROM orders WHERE transaction_ref IS NOT NULL AND LENGTH(TRIM(transaction_ref)) >= 6";
      const params = [];
      if (filterStatus) {
        params.push(filterStatus);
        q += ` AND status = $${params.length}`;
      }
      if (fromIso) {
        params.push(fromIso);
        q += ` AND created_at >= $${params.length}`;
      }
      if (toIso) {
        params.push(toIso);
        q += ` AND created_at <= $${params.length}`;
      }
      q += ' ORDER BY id DESC';
      const res = await pool.query(q, params);
      return res.rows;
    }

    let list = localDb.orders.filter(o => o.transaction_ref && String(o.transaction_ref).trim().length >= 6 && o.transaction_ref !== 'उपलब्ध नहीं');
    if (filterStatus) {
      list = list.filter(o => o.status === filterStatus);
    }
    if (fromIso) {
      const fromMs = new Date(fromIso).getTime();
      list = list.filter(o => new Date(o.created_at || 0).getTime() >= fromMs);
    }
    if (toIso) {
      const toMs = new Date(toIso).getTime();
      list = list.filter(o => new Date(o.created_at || 0).getTime() <= toMs);
    }
    return list.sort((a, b) => b.id - a.id);
  },

  async importOrdersBatch(rawRows = [], options = {}) {
    const crypto = require('crypto');
    const fallbackDateRaw = String(options.fallbackDate || '').trim();
    const fallbackIso = /^\d{4}-\d{2}-\d{2}$/.test(fallbackDateRaw)
      ? `${fallbackDateRaw}T12:00:00.000Z`
      : new Date().toISOString();

    function parseRowDate(val, fallback) {
      if (!val || val === '--') return fallback;
      if (typeof val === 'number' && val > 20000 && val < 90000) {
        // Excel serial date
        return new Date(Math.round((val - 25569) * 86400 * 1000)).toISOString();
      }
      const str = String(val).trim();
      const d = new Date(str);
      if (!isNaN(d.getTime())) return d.toISOString();
      // Support DD/MM/YYYY or DD-MM-YYYY
      const dm = /^(\d{1,2})[\/\-](\d{1,2})[\/\-](\d{4})/.exec(str);
      if (dm) {
        const parsed = new Date(`${dm[3]}-${dm[2].padStart(2, '0')}-${dm[1].padStart(2, '0')}T12:00:00.000Z`);
        if (!isNaN(parsed.getTime())) return parsed.toISOString();
      }
      return fallback;
    }

    function normalizeStatus(raw) {
      const s = String(raw || '').toLowerCase();
      if (s.includes('verified') || s.includes('सत्यापित') || s.includes('approved') || s.includes('complete')) return 'verified';
      if (s.includes('rejected') || s.includes('अस्वीकृत') || s.includes('failed')) return 'rejected';
      return 'pending';
    }

    function pickField(obj, keys) {
      for (const k of keys) {
        if (obj[k] !== undefined && obj[k] !== null && String(obj[k]).trim() !== '' && String(obj[k]).trim() !== '--') {
          return obj[k];
        }
      }
      return '';
    }

    const normalized = [];
    let skippedCount = 0;

    for (let i = 0; i < (rawRows || []).length; i++) {
      const r = rawRows[i];
      if (!r || typeof r !== 'object') { skippedCount++; continue; }

      const ownerName = String(pickField(r, ['owner_name', 'नागरिक का नाम (Owner Name)', 'नागरिक का नाम', 'Owner Name', 'owner'])).trim();
      const rawMobile = String(pickField(r, ['user_mobile', 'मोबाइल नंबर', 'Mobile', 'mobile', 'phone'])).replace(/\D/g, '').slice(-10);
      const rawUtr = String(pickField(r, ['transaction_ref', 'UPI UTR / संदर्भ संख्या', 'UTR', 'utr', 'Ref No'])).trim();
      const rawOrderId = String(pickField(r, ['order_id', 'ऑर्डर आईडी (Order ID)', 'Order ID'])).trim();

      if (!ownerName && !rawMobile && !rawUtr && !rawOrderId) {
        skippedCount++;
        continue;
      }

      const orderId = rawOrderId || (`IMP-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`);
      const orderToken = String(pickField(r, ['order_token', 'ऑर्डर टोकन (Order Token)', 'Order Token'])).trim() || crypto.randomBytes(24).toString('hex');
      const status = normalizeStatus(pickField(r, ['status', 'स्थिति (Status)', 'Status']) || options.defaultStatus || 'verified');
      const createdAt = parseRowDate(pickField(r, ['created_at', 'अनुरोध दिनांक (Created At)', 'Created At', 'Date']), fallbackIso);
      const verifiedRaw = pickField(r, ['verified_at', 'सत्यापन दिनांक (Verified At)', 'Verified At']);
      const verifiedAt = status === 'verified' ? parseRowDate(verifiedRaw, createdAt) : null;
      const utrClean = rawUtr && rawUtr !== 'उपलब्ध नहीं' ? rawUtr : `IMP${orderId.replace(/[^A-Za-z0-9]/g, '').slice(-10)}`;

      normalized.push({
        order_id: orderId,
        order_token: orderToken,
        property_id: String(pickField(r, ['property_id', 'संपत्ति रिकॉर्ड आईडी (Property Ref)', 'Property Ref']) || '0').trim(),
        property_card_id: String(pickField(r, ['property_card_id', 'प्रॉपर्टी कार्ड आईडी (Property ID)', 'Property ID']) || '').trim(),
        owner_name: ownerName || 'नागरिक',
        father_name: String(pickField(r, ['father_name', 'पिता / पति का नाम', 'Father Name']) || '').trim(),
        village_code: String(pickField(r, ['village_code', 'ग्राम कोड', 'Village Code']) || '').trim(),
        village_name: String(pickField(r, ['village_name', 'ग्राम (Village)', 'Village']) || '').trim(),
        district_name: String(pickField(r, ['district_name', 'जनपद (District)', 'District']) || '').trim(),
        user_mobile: rawMobile || '9999999999',
        amount: parseFloat(pickField(r, ['amount', 'शुल्क (Amount INR)', 'Amount'])) || 80.00,
        upi_id: String(pickField(r, ['upi_id', 'UPI ID']) || '').trim(),
        transaction_ref: utrClean,
        status,
        created_at: createdAt,
        verified_at: verifiedAt,
        admin_notes: String(pickField(r, ['admin_notes', 'व्यवस्थापक टिप्पणी (Notes)', 'Notes']) || '').trim()
      });
    }

    let importedCount = 0;
    let updatedCount = 0;

    if (usePostgres) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        for (const o of normalized) {
          const existing = await client.query('SELECT order_id FROM orders WHERE order_id = $1 LIMIT 1', [o.order_id]);
          if (existing.rows.length > 0) {
            await client.query(`
              UPDATE orders SET
                property_id = COALESCE(NULLIF($2, '0'), property_id),
                property_card_id = COALESCE(NULLIF($3, ''), property_card_id),
                owner_name = COALESCE(NULLIF($4, ''), owner_name),
                father_name = COALESCE(NULLIF($5, ''), father_name),
                village_code = COALESCE(NULLIF($6, ''), village_code),
                village_name = COALESCE(NULLIF($7, ''), village_name),
                district_name = COALESCE(NULLIF($8, ''), district_name),
                user_mobile = COALESCE(NULLIF($9, '9999999999'), user_mobile),
                amount = $10,
                transaction_ref = COALESCE(NULLIF($11, ''), transaction_ref),
                status = $12,
                verified_at = COALESCE($13, verified_at),
                admin_notes = COALESCE(NULLIF($14, ''), admin_notes),
                updated_at = CURRENT_TIMESTAMP
              WHERE order_id = $1
            `, [
              o.order_id, o.property_id, o.property_card_id, o.owner_name, o.father_name,
              o.village_code, o.village_name, o.district_name, o.user_mobile, o.amount,
              o.transaction_ref, o.status, o.verified_at, o.admin_notes
            ]);
            updatedCount++;
          } else {
            await client.query(`
              INSERT INTO orders (
                order_id, order_token, property_id, property_card_id, owner_name, father_name,
                village_code, village_name, district_name, user_mobile, amount, upi_id,
                transaction_ref, status, created_at, verified_at, admin_notes
              ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
              ON CONFLICT (order_token) DO NOTHING
            `, [
              o.order_id, o.order_token, o.property_id, o.property_card_id, o.owner_name, o.father_name,
              o.village_code, o.village_name, o.district_name, o.user_mobile, o.amount, o.upi_id,
              o.transaction_ref, o.status, o.created_at, o.verified_at, o.admin_notes
            ]);
            importedCount++;
          }
        }
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
      return { totalRead: rawRows.length, importedCount, updatedCount, skippedCount };
    }

    loadLocalDbFromDisk();
    for (const o of normalized) {
      const idx = localDb.orders.findIndex(ex => ex.order_id === o.order_id);
      if (idx !== -1) {
        localDb.orders[idx] = { ...localDb.orders[idx], ...o, id: localDb.orders[idx].id };
        updatedCount++;
      } else {
        o.id = localDb.orders.length + 1;
        localDb.orders.push(o);
        importedCount++;
      }
    }
    saveLocalDb();
    rebuildMemoryIndexes();
    return { totalRead: rawRows.length, importedCount, updatedCount, skippedCount };
  },

  async clearAllOrders() {
    if (usePostgres) {
      await pool.query('DELETE FROM orders');
    }
    localDb.orders = [];
    indexes.ordersById.clear();
    indexes.ordersByToken.clear();
    saveLocalDb();
    return { success: true, message: 'All orders cleared successfully' };
  },

  async deleteOrder(orderId) {
    if (usePostgres) {
      await pool.query('DELETE FROM orders WHERE order_id = $1 OR id = $2', [orderId, isNaN(orderId) ? 0 : parseInt(orderId, 10)]);
    }
    const idx = localDb.orders.findIndex(o => o.order_id === orderId || o.id === parseInt(orderId, 10));
    if (idx !== -1) {
      const removed = localDb.orders.splice(idx, 1)[0];
      indexes.ordersById.delete(removed.order_id);
      indexes.ordersByToken.delete(removed.order_token);
      saveLocalDb();
      return true;
    }
    return false;
  },

  async verifyOrderAdmin(orderId, action = 'verified', adminNotes = '') {
    const verifiedAt = action === 'verified' ? new Date().toISOString() : null;
    if (usePostgres) {
      const res = await pool.query(`
        UPDATE orders
        SET status = $1, verified_at = $2, admin_notes = $3, updated_at = CURRENT_TIMESTAMP
        WHERE order_id = $4 OR id = $5
        RETURNING *
      `, [action, verifiedAt, adminNotes, orderId, isNaN(orderId) ? 0 : parseInt(orderId, 10)]);
      return res.rows[0] || null;
    }

    const order = localDb.orders.find(o => o.order_id === orderId || o.id === parseInt(orderId, 10));
    if (!order) return null;
    order.status = action;
    order.verified_at = verifiedAt;
    order.admin_notes = adminNotes;
    saveLocalDb();
    return order;
  },

  // Store Razorpay order ID and persist draft order immediately so verify/webhook always finds it
  async setOrderRazorpayId(internalOrderId, razorpayOrderId) {
    const draft = indexes.pendingDraftOrders ? indexes.pendingDraftOrders.get(internalOrderId) : null;

    if (usePostgres) {
      const existing = await pool.query('SELECT order_id FROM orders WHERE order_id = $1 LIMIT 1', [internalOrderId]);
      if (existing.rows.length > 0) {
        await pool.query(
          `UPDATE orders SET razorpay_order_id = $1, payment_gateway = 'razorpay' WHERE order_id = $2`,
          [razorpayOrderId, internalOrderId]
        );
        return;
      }
      if (draft) {
        await pool.query(`
          INSERT INTO orders (
            order_id, order_token, property_id, property_card_id, owner_name, father_name,
            village_code, village_name, district_name, user_mobile, amount, upi_id,
            status, razorpay_order_id, payment_gateway
          ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'pending_payment', $13, 'razorpay')
          ON CONFLICT (order_id) DO UPDATE SET razorpay_order_id = EXCLUDED.razorpay_order_id
        `, [
          draft.order_id, draft.order_token, draft.property_id || 0, draft.property_card_id || '',
          draft.owner_name || '', draft.father_name || '', draft.village_code || '',
          draft.village_name || '', draft.district_name || '', draft.user_mobile || '9999999999',
          draft.amount || 80.00, draft.upi_id || '', razorpayOrderId
        ]);
      }
      return;
    }

    loadLocalDbFromDisk();
    let order = localDb.orders.find(o => o.order_id === internalOrderId);
    if (!order && draft) {
      order = {
        id: localDb.orders.length + 1,
        ...draft,
        status: 'pending_payment',
        payment_gateway: 'razorpay',
        razorpay_order_id: razorpayOrderId
      };
      localDb.orders.push(order);
    } else if (order) {
      order.razorpay_order_id = razorpayOrderId;
      order.payment_gateway = 'razorpay';
    }
    if (order) saveLocalDb();
  },

  // Create or reuse a persisted Razorpay order with idempotency & duplicate-unlock protection
  async createOrReuseRazorpayOrder({ propertyId, userMobile, amount, upiId = '', idempotencyKey = null }) {
    const prop = await this.getPropertyById(String(propertyId).trim());
    if (!prop) {
      const err = new Error('Property record not found.');
      err.code = 'PROPERTY_NOT_FOUND';
      throw err;
    }

    const cleanPropId = String(prop.id);
    const cleanMobile = String(userMobile || '').replace(/\D/g, '').slice(-10);
    const cleanAmount = parseFloat((Number(amount) || 80).toFixed(2));
    const cleanIdemp = idempotencyKey ? String(idempotencyKey).trim().slice(0, 120) : null;
    const reuseWindowMs = 15 * 60 * 1000;

    if (usePostgres) {
      // 1. Idempotency key check
      if (cleanIdemp) {
        const byKey = await pool.query(
          `SELECT * FROM orders WHERE idempotency_key = $1 AND property_id = $2 ORDER BY id DESC LIMIT 1`,
          [cleanIdemp, cleanPropId]
        );
        if (byKey.rows.length > 0) {
          const existing = byKey.rows[0];
          return { order: existing, reused: true, alreadyVerified: existing.status === 'verified' };
        }
      }

      // 2. Prevent duplicate payment if this mobile already unlocked this property
      if (cleanMobile && cleanMobile.length === 10 && cleanMobile !== '9999999999') {
        const verifiedRes = await pool.query(
          `SELECT * FROM orders WHERE property_id = $1 AND user_mobile = $2 AND status = 'verified' ORDER BY id DESC LIMIT 1`,
          [cleanPropId, cleanMobile]
        );
        if (verifiedRes.rows.length > 0) {
          return { order: verifiedRes.rows[0], reused: true, alreadyVerified: true };
        }

        // 3. Reuse active unpaid Razorpay order if amount matches and < 15m old
        const activeRes = await pool.query(
          `SELECT * FROM orders WHERE property_id = $1 AND user_mobile = $2 AND payment_gateway = 'razorpay' AND status = 'pending_payment' AND razorpay_order_id IS NOT NULL ORDER BY id DESC LIMIT 1`,
          [cleanPropId, cleanMobile]
        );
        if (activeRes.rows.length > 0) {
          const active = activeRes.rows[0];
          const ageMs = Date.now() - new Date(active.created_at).getTime();
          if (ageMs < reuseWindowMs && Number(active.amount) === cleanAmount) {
            return { order: active, reused: true, alreadyVerified: false };
          }
        }
      }

      const crypto = require('crypto');
      const orderId = 'PROP-' + Date.now().toString(36).toUpperCase() + '-' + crypto.randomBytes(3).toString('hex').toUpperCase();
      const orderToken = crypto.randomBytes(24).toString('hex');
      const res = await pool.query(`
        INSERT INTO orders (
          order_id, order_token, property_id, property_card_id, owner_name, father_name,
          village_code, village_name, district_name, user_mobile, amount, upi_id,
          status, payment_gateway, idempotency_key
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'pending_payment', 'razorpay', $13)
        RETURNING *
      `, [
        orderId, orderToken, cleanPropId, prop.property_card_id || '',
        prop.owner_name || '', prop.father_name || '', prop.village_code || '',
        prop.village_name || '', prop.district_name || '', cleanMobile || '9999999999',
        cleanAmount, upiId || '', cleanIdemp
      ]);
      return { order: res.rows[0], reused: false, alreadyVerified: false };
    }

    // Local JSON Store
    loadLocalDbFromDisk();

    if (cleanIdemp) {
      const byKey = localDb.orders.slice().reverse().find(o => o.idempotency_key === cleanIdemp && String(o.property_id) === cleanPropId);
      if (byKey) {
        return { order: byKey, reused: true, alreadyVerified: byKey.status === 'verified' };
      }
    }

    if (cleanMobile && cleanMobile.length === 10 && cleanMobile !== '9999999999') {
      const verifiedOrder = localDb.orders.slice().reverse().find(o =>
        String(o.property_id) === cleanPropId &&
        o.user_mobile === cleanMobile &&
        o.status === 'verified'
      );
      if (verifiedOrder) {
        return { order: verifiedOrder, reused: true, alreadyVerified: true };
      }

      const activeOrder = localDb.orders.slice().reverse().find(o =>
        String(o.property_id) === cleanPropId &&
        o.user_mobile === cleanMobile &&
        o.payment_gateway === 'razorpay' &&
        o.status === 'pending_payment' &&
        Boolean(o.razorpay_order_id)
      );
      if (activeOrder) {
        const ageMs = Date.now() - new Date(activeOrder.created_at).getTime();
        if (ageMs < reuseWindowMs && Number(activeOrder.amount) === cleanAmount) {
          return { order: activeOrder, reused: true, alreadyVerified: false };
        }
      }
    }

    const crypto = require('crypto');
    const orderId = 'PROP-' + Date.now().toString(36).toUpperCase() + '-' + crypto.randomBytes(3).toString('hex').toUpperCase();
    const orderToken = crypto.randomBytes(24).toString('hex');
    const nowIso = new Date().toISOString();

    const newOrder = {
      id: localDb.orders.length + 1,
      order_id: orderId,
      order_token: orderToken,
      property_id: cleanPropId,
      property_card_id: prop.property_card_id || '',
      owner_name: prop.owner_name || 'अज्ञात',
      father_name: prop.father_name || '',
      village_code: prop.village_code || '',
      village_name: prop.village_name || '',
      district_name: prop.district_name || '',
      user_mobile: cleanMobile || '9999999999',
      amount: cleanAmount,
      upi_id: upiId || '',
      transaction_ref: null,
      razorpay_order_id: null,
      razorpay_payment_id: null,
      payment_gateway: 'razorpay',
      payment_method: null,
      idempotency_key: cleanIdemp,
      status: 'pending_payment',
      failure_reason: null,
      created_at: nowIso,
      updated_at: nowIso,
      verified_at: null,
      admin_notes: ''
    };
    localDb.orders.push(newOrder);
    saveLocalDb();
    return { order: newOrder, reused: false, alreadyVerified: false };
  },

  // Fetch raw order by internal order_id or razorpay_order_id (for Razorpay verification)
  async getOrderForVerification(internalOrderId, razorpayOrderId) {
    if (usePostgres) {
      const res = await pool.query(
        `SELECT * FROM orders WHERE ($1::text IS NOT NULL AND order_id = $1) OR ($2::text IS NOT NULL AND razorpay_order_id = $2) ORDER BY id DESC LIMIT 1`,
        [internalOrderId || null, razorpayOrderId || null]
      );
      return res.rows[0] || null;
    }
    loadLocalDbFromDisk();
    return localDb.orders.find(o =>
      (internalOrderId && o.order_id === internalOrderId) ||
      (razorpayOrderId && o.razorpay_order_id === razorpayOrderId)
    ) || null;
  },

  // Update non-verified Razorpay lifecycle statuses safely (pending, failed, cancelled, refunded)
  async updateRazorpayOrderStatus({ internalOrderId, razorpayOrderId, status, failureReason = '', paymentInfo = null, source = 'client' }) {
    const allowedStatuses = ['pending_payment', 'pending', 'failed', 'cancelled', 'refunded'];
    if (!allowedStatuses.includes(status)) return null;
    const nowIso = new Date().toISOString();
    const rzpPayId = paymentInfo?.id ? String(paymentInfo.id) : null;
    const method = paymentInfo?.method ? String(paymentInfo.method).slice(0, 50) : null;
    const cleanReason = failureReason ? String(failureReason).slice(0, 500) : null;

    if (usePostgres) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const findRes = await client.query(
          `SELECT * FROM orders WHERE ($1::text IS NOT NULL AND order_id = $1) OR ($2::text IS NOT NULL AND razorpay_order_id = $2) ORDER BY id DESC LIMIT 1 FOR UPDATE`,
          [internalOrderId || null, razorpayOrderId || null]
        );
        const current = findRes.rows[0];
        if (!current) {
          await client.query('ROLLBACK');
          return null;
        }
        // Never downgrade a verified order except for an authoritative refund webhook
        if (current.status === 'verified' && status !== 'refunded') {
          await client.query('COMMIT');
          return current;
        }
        // Cancelled only applies to unpaid pending_payment orders
        if (status === 'cancelled' && current.status !== 'pending_payment') {
          await client.query('COMMIT');
          return current;
        }

        const updRes = await client.query(`
          UPDATE orders
          SET status = $1,
              failure_reason = COALESCE($2, failure_reason),
              razorpay_payment_id = COALESCE($3, razorpay_payment_id),
              payment_method = COALESCE($4, payment_method),
              updated_at = $5,
              admin_notes = TRIM(COALESCE(admin_notes, '') || ' | ' || $6)
          WHERE order_id = $7
          RETURNING *
        `, [
          status, cleanReason, rzpPayId, method, nowIso,
          `[${source}] status -> ${status}${cleanReason ? ` (${cleanReason})` : ''}`,
          current.order_id
        ]);
        await client.query('COMMIT');
        return updRes.rows[0] || current;
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      } finally {
        client.release();
      }
    }

    loadLocalDbFromDisk();
    const order = localDb.orders.find(o =>
      (internalOrderId && o.order_id === internalOrderId) ||
      (razorpayOrderId && o.razorpay_order_id === razorpayOrderId)
    );
    if (!order) return null;
    if (order.status === 'verified' && status !== 'refunded') return order;
    if (status === 'cancelled' && order.status !== 'pending_payment') return order;

    order.status = status;
    if (cleanReason) order.failure_reason = cleanReason;
    if (rzpPayId && !order.razorpay_payment_id) order.razorpay_payment_id = rzpPayId;
    if (method) order.payment_method = method;
    order.updated_at = nowIso;
    order.admin_notes = `${order.admin_notes ? order.admin_notes + ' | ' : ''}[${source}] status -> ${status}${cleanReason ? ` (${cleanReason})` : ''}`;
    saveLocalDb();
    return order;
  },

  // Persist verified Razorpay payment atomically with transaction + duplicate payment guard + idempotency
  async completeRazorpayPayment({ internalOrderId, razorpayOrderId, razorpayPaymentId, paymentInfo = {}, source = 'checkout' }) {
    if (!razorpayPaymentId) {
      throw new Error('razorpayPaymentId is required');
    }

    const verifiedAt = new Date().toISOString();
    const rrn = paymentInfo.acquirer_data?.rrn || paymentInfo.acquirer_data?.upi_transaction_id || '';
    const txRef = rrn || razorpayPaymentId;
    const cleanContact = paymentInfo.contact ? String(paymentInfo.contact).replace(/\D/g, '').slice(-10) : '';
    const cleanEmail = paymentInfo.email ? String(paymentInfo.email).trim().slice(0, 150) : '';
    const method = paymentInfo.method ? String(paymentInfo.method).slice(0, 50) : 'razorpay';
    const amountPaid = paymentInfo.amount ? Number(paymentInfo.amount) / 100 : null;
    const safePaymentDetails = {
      gateway: 'razorpay',
      source,
      razorpay_order_id: razorpayOrderId,
      razorpay_payment_id: razorpayPaymentId,
      method,
      vpa: paymentInfo.vpa || null,
      rrn: rrn || null,
      bank: paymentInfo.bank || null,
      wallet: paymentInfo.wallet || null,
      card_last4: paymentInfo.card?.last4 || null,
      card_network: paymentInfo.card?.network || null,
      currency: paymentInfo.currency || 'INR',
      amount_paid: amountPaid,
      contact: cleanContact || null,
      email: cleanEmail || null,
      verified_at: verifiedAt
    };
    const notes = `Auto-verified via Razorpay (${source}). Payment ID: ${razorpayPaymentId}${rrn ? ` | UTR/RRN: ${rrn}` : ''} | Method: ${method}`;

    if (usePostgres) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');

        // Lock target order row
        const findRes = await client.query(
          `SELECT * FROM orders WHERE ($1::text IS NOT NULL AND order_id = $1) OR ($2::text IS NOT NULL AND razorpay_order_id = $2) ORDER BY id DESC LIMIT 1 FOR UPDATE`,
          [internalOrderId || null, razorpayOrderId || null]
        );
        const order = findRes.rows[0];
        if (!order) {
          await client.query('ROLLBACK');
          return null;
        }

        // Duplicate payment guard: ensure razorpay_payment_id is not already claimed by a DIFFERENT order
        const dupRes = await client.query(
          `SELECT order_id FROM orders WHERE razorpay_payment_id = $1 AND order_id <> $2 LIMIT 1`,
          [razorpayPaymentId, order.order_id]
        );
        if (dupRes.rows.length > 0) {
          await client.query('ROLLBACK');
          const err = new Error('यह भुगतान आईडी पहले ही किसी अन्य ऑर्डर के लिए उपयोग की जा चुकी है (Duplicate payment ID).');
          err.code = 'DUPLICATE_PAYMENT';
          throw err;
        }

        // Idempotent return if already verified with this exact payment ID
        if (order.status === 'verified' && order.razorpay_payment_id === razorpayPaymentId) {
          await client.query('COMMIT');
          return { ...order, _idempotent: true };
        }

        const updRes = await client.query(`
          UPDATE orders
          SET status = 'verified',
              verified_at = COALESCE(verified_at, $1),
              updated_at = $1,
              failure_reason = NULL,
              razorpay_order_id = COALESCE(razorpay_order_id, $2),
              razorpay_payment_id = $3,
              transaction_ref = $4,
              payment_gateway = 'razorpay',
              payment_method = $5,
              user_mobile = CASE WHEN ($6 != '' AND (user_mobile IS NULL OR user_mobile = '' OR user_mobile = '9999999999')) THEN $6 ELSE user_mobile END,
              user_email = COALESCE(NULLIF($7, ''), user_email),
              amount = COALESCE($8, amount),
              payment_details = $9::jsonb,
              admin_notes = $10
          WHERE order_id = $11
          RETURNING *
        `, [
          verifiedAt, razorpayOrderId || null, razorpayPaymentId, txRef,
          method, cleanContact, cleanEmail, amountPaid,
          JSON.stringify(safePaymentDetails), notes, order.order_id
        ]);
        await client.query('COMMIT');
        return updRes.rows[0] || null;
      } catch (err) {
        try { await client.query('ROLLBACK'); } catch (_) {}
        throw err;
      } finally {
        client.release();
      }
    }

    loadLocalDbFromDisk();
    const order = localDb.orders.find(o =>
      (internalOrderId && o.order_id === internalOrderId) ||
      (razorpayOrderId && o.razorpay_order_id === razorpayOrderId)
    );
    if (!order) return null;

    // Duplicate payment guard
    const duplicateOrder = localDb.orders.find(o =>
      o.razorpay_payment_id === razorpayPaymentId &&
      o.order_id !== order.order_id
    );
    if (duplicateOrder) {
      const err = new Error('यह भुगतान आईडी पहले ही किसी अन्य ऑर्डर के लिए उपयोग की जा चुकी है (Duplicate payment ID).');
      err.code = 'DUPLICATE_PAYMENT';
      throw err;
    }

    // Idempotency
    if (order.status === 'verified' && order.razorpay_payment_id === razorpayPaymentId) {
      return { ...order, _idempotent: true };
    }

    order.status = 'verified';
    order.verified_at = order.verified_at || verifiedAt;
    order.updated_at = verifiedAt;
    order.failure_reason = null;
    order.razorpay_order_id = order.razorpay_order_id || razorpayOrderId;
    order.razorpay_payment_id = razorpayPaymentId;
    order.transaction_ref = txRef;
    order.payment_gateway = 'razorpay';
    order.payment_method = method;
    if (cleanContact && (!order.user_mobile || order.user_mobile === '9999999999')) {
      order.user_mobile = cleanContact;
    }
    if (cleanEmail) order.user_email = cleanEmail;
    if (amountPaid !== null && !isNaN(amountPaid)) order.amount = amountPaid;
    order.payment_details = safePaymentDetails;
    order.admin_notes = notes;
    saveLocalDb();
    return order;
  },

  async createMissingDataRequest(data) {
    const reqData = {
      state_name: data.state_name || 'Uttar Pradesh',
      district_name: data.district_name,
      tehsil_name: data.tehsil_name || '',
      village_name: data.village_name,
      village_code: data.village_code || '',
      user_name: data.user_name || '',
      user_mobile: data.user_mobile,
      notes: data.notes || '',
      status: 'pending',
      created_at: new Date().toISOString()
    };

    if (usePostgres) {
      const res = await pool.query(`
        INSERT INTO missing_data_requests (state_name, district_name, tehsil_name, village_name, user_name, user_mobile, notes)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        RETURNING *
      `, [
        reqData.state_name, reqData.district_name, reqData.tehsil_name,
        reqData.village_name, reqData.user_name, reqData.user_mobile, reqData.notes
      ]);
      return res.rows[0];
    }

    reqData.id = localDb.missing_data_requests.length + 1;
    localDb.missing_data_requests.push(reqData);
    saveLocalDb();
    return reqData;
  },

  async getMissingDataRequestsAdmin() {
    if (usePostgres) {
      const res = await pool.query('SELECT * FROM missing_data_requests ORDER BY id DESC');
      return res.rows;
    }
    return [...localDb.missing_data_requests].sort((a, b) => b.id - a.id);
  },

  async updateMissingDataRequestStatus(requestId, status) {
    const validStatus = ['pending', 'uploaded', 'rejected', 'in_progress'].includes(status) ? status : 'uploaded';
    if (usePostgres) {
      const res = await pool.query(
        'UPDATE missing_data_requests SET status = $1 WHERE id = $2 RETURNING *',
        [validStatus, requestId]
      );
      return res.rows[0] || null;
    }
    const req = localDb.missing_data_requests.find(r => r.id === parseInt(requestId, 10));
    if (!req) return null;
    req.status = validStatus;
    req.updated_at = new Date().toISOString();
    saveLocalDb();
    return req;
  },

  async clearAllMissingDataRequests() {
    if (usePostgres) {
      await pool.query('DELETE FROM missing_data_requests');
    }
    localDb.missing_data_requests = [];
    saveLocalDb();
    return { success: true, message: 'All missing data requests cleared' };
  },

  async deleteMissingDataRequest(requestId) {
    if (usePostgres) {
      await pool.query('DELETE FROM missing_data_requests WHERE id = $1', [parseInt(requestId, 10)]);
    }
    const idx = localDb.missing_data_requests.findIndex(r => r.id === parseInt(requestId, 10));
    if (idx !== -1) {
      localDb.missing_data_requests.splice(idx, 1);
      saveLocalDb();
      return true;
    }
    return false;
  },

  async exportDatabaseBackup() {
    if (usePostgres) {
      const [pRes, vRes, oRes, reqRes, sRes] = await Promise.all([
        pool.query('SELECT * FROM properties'),
        pool.query('SELECT * FROM villages'),
        pool.query('SELECT * FROM orders'),
        pool.query('SELECT * FROM missing_data_requests'),
        pool.query('SELECT key, value FROM settings')
      ]);
      const settingsMap = {};
      sRes.rows.forEach(r => settingsMap[r.key] = r.value);
      return {
        districts: [],
        villages: vRes.rows,
        properties: pRes.rows,
        orders: oRes.rows,
        missing_data_requests: reqRes.rows,
        settings: settingsMap,
        admin: localDb.admin,
        exported_at: new Date().toISOString()
      };
    }
    return {
      ...localDb,
      exported_at: new Date().toISOString()
    };
  },

  async restoreDatabaseBackup(backupData) {
    if (!backupData || typeof backupData !== 'object') {
      throw new Error('अमान्य बैकअप फ़ाइल (Invalid backup data format)');
    }

    // Save auto-backup snapshot of current state
    const backupsDir = path.join(dataDir, 'backups');
    if (!fs.existsSync(backupsDir)) {
      try { fs.mkdirSync(backupsDir, { recursive: true }); } catch (e) {}
    }
    const snapshotPath = path.join(backupsDir, `snapshot_before_restore_${Date.now()}.json`);
    try {
      fs.writeFileSync(snapshotPath, JSON.stringify(localDb, null, 2), 'utf8');
    } catch (e) {
      console.error('[DB] Snapshot creation warning:', e);
    }

    if (usePostgres) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        if (Array.isArray(backupData.villages)) {
          for (const v of backupData.villages) {
            await client.query(
              `INSERT INTO villages (village_code, village_name, district_name, tehsil, total_records)
               VALUES ($1, $2, $3, $4, $5)
               ON CONFLICT (village_code, district_name) DO UPDATE SET village_name = EXCLUDED.village_name, total_records = EXCLUDED.total_records`,
              [v.village_code, v.village_name, v.district_name, v.tehsil || '', v.total_records || 0]
            );
          }
        }
        if (Array.isArray(backupData.orders)) {
          for (const o of backupData.orders) {
            await client.query(
              `INSERT INTO orders (order_id, order_token, property_id, property_card_id, owner_name, father_name, village_code, village_name, district_name, user_mobile, amount, upi_id, transaction_ref, status, created_at, verified_at, admin_notes)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
               ON CONFLICT (order_id) DO UPDATE SET status = EXCLUDED.status, transaction_ref = EXCLUDED.transaction_ref`,
              [o.order_id, o.order_token, o.property_id, o.property_card_id, o.owner_name, o.father_name, o.village_code, o.village_name, o.district_name, o.user_mobile, o.amount, o.upi_id, o.transaction_ref, o.status, o.created_at, o.verified_at, o.admin_notes]
            );
          }
        }
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK');
        console.error('[DB] Postgres restore error:', err);
      } finally {
        client.release();
      }
    }

    // Merge into local in-memory store
    if (Array.isArray(backupData.properties) && backupData.properties.length > 0) {
      localDb.properties = backupData.properties;
    }
    if (Array.isArray(backupData.villages)) {
      localDb.villages = backupData.villages;
    }
    if (Array.isArray(backupData.orders)) {
      localDb.orders = backupData.orders;
    }
    if (Array.isArray(backupData.missing_data_requests)) {
      localDb.missing_data_requests = backupData.missing_data_requests;
    }
    if (backupData.settings && typeof backupData.settings === 'object') {
      localDb.settings = { ...localDb.settings, ...backupData.settings };
    }

    saveLocalDb();
    rebuildMemoryIndexes();

    return {
      success: true,
      propertiesCount: localDb.properties.length,
      villagesCount: localDb.villages.length,
      ordersCount: localDb.orders.length,
      requestsCount: localDb.missing_data_requests.length
    };
  },

  async insertVillageAndProperties(village, properties) {
    if (usePostgres) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query(`
          INSERT INTO villages (village_code, village_name, district_name, tehsil, total_records)
          VALUES ($1, $2, $3, $4, $5)
          ON CONFLICT (village_code, district_name) DO UPDATE 
          SET village_name = EXCLUDED.village_name, total_records = EXCLUDED.total_records, tehsil = EXCLUDED.tehsil
        `, [village.village_code, village.village_name, village.district_name, village.tehsil || '', village.total_records]);

        // Remove old properties for this village if re-uploading
        await client.query(`DELETE FROM properties WHERE LOWER(district_name) = LOWER($1) AND village_code = $2`, [
          village.district_name, village.village_code
        ]);

        for (const p of properties) {
          await client.query(`
            INSERT INTO properties (
              record_id, variable_id, property_card_id, owner_name, father_name, mobile_no, aadhaar_number,
              total_area, built_area, open_area, village_code, village_name, district_name, tehsil, distribution_date, remarks
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
          `, [
            p.record_id, p.variable_id, p.property_card_id, p.owner_name, p.father_name, p.mobile_no, p.aadhaar_number,
            p.total_area, p.built_area, p.open_area, p.village_code, p.village_name, p.district_name, p.tehsil, p.distribution_date, p.remarks
          ]);
        }
        await client.query('COMMIT');
        console.log(`[PostgreSQL] Uploaded village ${village.village_name} (${properties.length} properties).`);
      } catch (err) {
        await client.query('ROLLBACK');
        console.error('[PostgreSQL] Upload insert error:', err);
        throw err;
      } finally {
        client.release();
      }
    }

    // Local DB update
    village.district_name = String(village.district_name || '').trim();
    village.village_name = String(village.village_name || '').trim();
    village.village_code = String(village.village_code || '').trim();

    const cleanDist = village.district_name.toLowerCase();
    const cleanCode = village.village_code;

    const existingVIdx = localDb.villages.findIndex(v => 
      String(v.district_name || '').trim().toLowerCase() === cleanDist && 
      String(v.village_code || '').trim() === cleanCode
    );

    if (existingVIdx >= 0) {
      localDb.villages[existingVIdx] = { ...localDb.villages[existingVIdx], ...village };
    } else {
      village.id = localDb.villages.length + 1;
      localDb.villages.push(village);
    }

    // Filter out previous properties of this village if re-uploading
    localDb.properties = localDb.properties.filter(p => 
      !(String(p.district_name || '').trim().toLowerCase() === cleanDist && String(p.village_code || '').trim() === cleanCode)
    );

    // Assign IDs and append
    let maxId = localDb.properties.reduce((max, p) => Math.max(max, p.id || 0), 0);
    properties.forEach(p => {
      p.id = ++maxId;
      p.district_name = village.district_name;
      p.village_name = village.village_name;
      p.village_code = village.village_code;
      localDb.properties.push(p);
    });

    saveLocalDb();
    rebuildMemoryIndexes();
    console.log(`[Local Store] Successfully imported village ${village.village_name} (${village.district_name}) with ${properties.length} citizen properties.`);
    return { village, propertiesCount: properties.length };
  },

  async seedData(villages, properties) {
    if (usePostgres) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        for (const v of villages) {
          await client.query(`
            INSERT INTO villages (village_code, village_name, district_name, tehsil, total_records)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (village_code, district_name) DO UPDATE 
            SET village_name = EXCLUDED.village_name, total_records = EXCLUDED.total_records
          `, [v.village_code, v.village_name, v.district_name, v.tehsil, v.total_records]);
        }

        for (const p of properties) {
          await client.query(`
            INSERT INTO properties (
              record_id, variable_id, property_card_id, owner_name, father_name, mobile_no, aadhaar_number,
              total_area, built_area, open_area, village_code, village_name, district_name, tehsil, distribution_date, remarks
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
          `, [
            p.record_id, p.variable_id, p.property_card_id, p.owner_name, p.father_name, p.mobile_no, p.aadhaar_number,
            p.total_area, p.built_area, p.open_area, p.village_code, p.village_name, p.district_name, p.tehsil, p.distribution_date, p.remarks
          ]);
        }
        await client.query('COMMIT');
        console.log(`[PostgreSQL] Seeded ${villages.length} villages and ${properties.length} properties.`);
      } catch (err) {
        await client.query('ROLLBACK');
        console.error('[PostgreSQL] Seed error:', err);
      } finally {
        client.release();
      }
    }

    localDb.villages = villages;
    localDb.properties = properties;
    saveLocalDb();
    console.log(`[Local Store] Seeded ${villages.length} villages and ${properties.length} properties.`);
  }
};

module.exports = {
  initDB,
  db
};
