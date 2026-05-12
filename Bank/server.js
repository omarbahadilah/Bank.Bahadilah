const express = require('express');
const mssql = require('mssql');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');
require('dotenv').config();

const app = express();
app.use(express.static(__dirname));
app.use(cors());
app.use(express.json());

const dbConfig = {
  server: 'localhost',
  port: 1433,
  database: 'bahadilah_bank',
  user: 'bank_user',
  password: 'Bank@2026!',
  options: { trustServerCertificate: true, encrypt: false }
};

// إيقاف السيرفر فوراً في حال عدم وجود القيم الحساسة في ملف .env
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  console.error('❌ خطأ فادح: يجب تعريف JWT_SECRET في ملف .env');
  process.exit(1);
}

const SALT_ROUNDS = 12;

const ADMIN_EMAIL = process.env.ADMIN_EMAIL;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
if (!ADMIN_EMAIL || !ADMIN_PASSWORD) {
  console.error('❌ خطأ فادح: يجب تعريف ADMIN_EMAIL و ADMIN_PASSWORD في ملف .env');
  process.exit(1);
}

let pool;
async function getPool() {
  if (!pool) pool = await mssql.connect(dbConfig);
  return pool;
}

function generateAccountNumber() {
  return 'BB-' + Math.floor(100000000 + Math.random() * 900000000);
}

function validatePassword(pwd) {
  if (!pwd || pwd.length < 8) return 'كلمة المرور يجب أن تكون 8 خانات على الأقل';
  if (!/[A-Z]/.test(pwd)) return 'يجب أن تحتوي على حرف كبير';
  if (!/[a-z]/.test(pwd)) return 'يجب أن تحتوي على حرف صغير';
  if (!/[!@#$.]/.test(pwd)) return 'يجب أن تحتوي على رمز (!@#$.)';
  return null;
}

function authMiddleware(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer '))
    return res.status(401).json({ error: 'غير مصرح — سجّل دخولك أولاً' });
  try {
    req.user = jwt.verify(header.slice(7), JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'الجلسة منتهية — سجّل دخولك مجدداً' });
  }
}

function adminMiddleware(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer '))
    return res.status(401).json({ error: 'غير مصرح' });
  try {
    const decoded = jwt.verify(header.slice(7), JWT_SECRET);
    if (decoded.role !== 'admin')
      return res.status(403).json({ error: 'صلاحيات غير كافية — أدمن فقط' });
    req.user = decoded;
    next();
  } catch {
    return res.status(401).json({ error: 'الجلسة منتهية' });
  }
}

let rates = { USD: 1593.75, SAR: 425, YER: 1 };

app.get('/api/rates', (req, res) => {
  res.json(rates);
});

app.post('/api/admin/rates', adminMiddleware, (req, res) => {
  const { USD, SAR, YER } = req.body;
  if (!USD || !SAR || !YER || USD < 1 || SAR < 1 || YER <= 0)
    return res.status(400).json({ error: 'أدخل أسعاراً صحيحة' });
  rates.USD = Number(USD);
  rates.SAR = Number(SAR);
  rates.YER = Number(YER);
  console.log('✅ أسعار معدّلة يدوياً من الأدمن:', rates);
  res.json({ message: 'تم حفظ الأسعار', rates });
});

app.post('/api/register', async (req, res) => {
  const { first_name, father_name, grand_name, family_name, email, phone_code, phone, password } = req.body;
  const full_name = [first_name, father_name, grand_name, family_name].filter(Boolean).join(' ').trim();
  if (!full_name || !email || !password)
    return res.status(400).json({ error: 'الرجاء تعبئة جميع الحقول' });

  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!emailRegex.test(email))
    return res.status(400).json({ error: 'صيغة البريد الإلكتروني غير صحيحة' });

  const pwdError = validatePassword(password);
  if (pwdError) return res.status(400).json({ error: pwdError });

  const phone_full = (phone_code || '') + (phone || '');

  try {
    const db = await getPool();

    const existing = await db.request()
      .input('email', mssql.NVarChar, email)
      .query('SELECT user_id FROM Users WHERE email = @email');
    if (existing.recordset.length > 0)
      return res.status(409).json({ error: 'البريد الإلكتروني مسجّل مسبقاً' });

    if (phone_full.length > 3) {
      const phoneCheck = await db.request()
        .input('phone', mssql.NVarChar, phone_full)
        .query('SELECT user_id FROM Users WHERE phone = @phone');
      if (phoneCheck.recordset.length > 0)
        return res.status(409).json({ error: 'هذا الرقم مستخدم، ادخل رقم جديد' });
    }

    const password_hash = await bcrypt.hash(password, SALT_ROUNDS);
    const account_number = generateAccountNumber();

    const userResult = await db.request()
      .input('first_name', mssql.NVarChar, first_name || '')
      .input('father_name', mssql.NVarChar, father_name || '')
      .input('grand_name', mssql.NVarChar, grand_name || '')
      .input('family_name', mssql.NVarChar, family_name || '')
      .input('full_name', mssql.NVarChar, full_name)
      .input('email', mssql.NVarChar, email)
      .input('phone', mssql.NVarChar, phone_full)
      .input('password_hash', mssql.NVarChar, password_hash)
      .query(`INSERT INTO Users (first_name, father_name, grand_name, family_name, full_name, email, phone, password_hash)
              OUTPUT INSERTED.user_id
              VALUES (@first_name, @father_name, @grand_name, @family_name, @full_name, @email, @phone, @password_hash)`);

    const user_id = userResult.recordset[0].user_id;

    for (const cur of ['YER', 'SAR', 'USD']) {
      const accNum = cur === 'YER' ? account_number : generateAccountNumber();
      await db.request()
        .input('user_id', mssql.Int, user_id)
        .input('account_number', mssql.NVarChar, accNum)
        .input('currency', mssql.NVarChar, cur)
        .query(`INSERT INTO Accounts (user_id, account_number, balance, currency)
                VALUES (@user_id, @account_number, 0, @currency)`);
    }

    const token = jwt.sign(
      { user_id, email, full_name, role: 'user' },
      JWT_SECRET,
      { expiresIn: '8h' }
    );
    res.status(201).json({ message: 'تم إنشاء الحساب بنجاح', account_number, token, role: 'user' });
  } catch (err) {
    console.error('register error:', err.message);
    res.status(500).json({ error: 'حدث خطأ في الخادم' });
  }
});

app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.status(400).json({ error: 'أدخل البريد أو الجوال وكلمة المرور' });

  if (email === ADMIN_EMAIL && password === ADMIN_PASSWORD) {
    const token = jwt.sign(
      { user_id: 0, email: ADMIN_EMAIL, full_name: 'المدير', role: 'admin' },
      JWT_SECRET,
      { expiresIn: '8h' }
    );
    return res.json({ token, role: 'admin', full_name: 'المدير' });
  }

  try {
    const db = await getPool();
    const result = await db.request()
      .input('identifier', mssql.NVarChar, email)
      .query(`SELECT user_id, full_name, email, phone, password_hash, role
              FROM Users
              WHERE email = @identifier OR phone = @identifier`);

    if (!result.recordset.length)
      return res.status(401).json({ error: 'البريد أو الجوال غير مسجّل' });

    const user = result.recordset[0];
    const match = await bcrypt.compare(password, user.password_hash);
    if (!match)
      return res.status(401).json({ error: 'كلمة المرور غير صحيحة' });

    const token = jwt.sign(
      { user_id: user.user_id, email: user.email, full_name: user.full_name, role: user.role || 'user' },
      JWT_SECRET,
      { expiresIn: '8h' }
    );
    res.json({ token, role: user.role || 'user', full_name: user.full_name });
  } catch (err) {
    console.error('login error:', err.message);
    res.status(500).json({ error: 'حدث خطأ في الخادم' });
  }
});

app.get('/api/me', authMiddleware, async (req, res) => {
  if (req.user.role === 'admin')
    return res.json({ user_id: 0, full_name: 'المدير', email: ADMIN_EMAIL, phone: '', account_number: 'ADMIN', balance: 0, currency: 'YER', status: 'active' });
  try {
    const db = await getPool();
    const result = await db.request()
      .input('user_id', mssql.Int, req.user.user_id)
      .query(`SELECT TOP 1
                u.user_id, u.first_name, u.father_name, u.grand_name, u.family_name,
                u.full_name, u.email, u.phone,
                a.account_number, a.balance, a.currency, a.status
              FROM Users u
              JOIN Accounts a ON a.user_id = u.user_id
              WHERE u.user_id = @user_id AND a.currency = 'YER'
              ORDER BY a.account_id ASC`);
    res.json(result.recordset[0] || {});
  } catch (err) {
    console.error('me error:', err.message);
    res.status(500).json({ error: 'خطأ في جلب البيانات' });
  }
});

app.patch('/api/me', authMiddleware, async (req, res) => {
  if (req.user.role === 'admin') return res.json({ message: 'تم الحفظ' });
  const { first_name, father_name, grand_name, family_name } = req.body;
  const full_name = [first_name, father_name, grand_name, family_name].filter(Boolean).join(' ').trim();
  try {
    const db = await getPool();
    await db.request()
      .input('user_id', mssql.Int, req.user.user_id)
      .input('first_name', mssql.NVarChar, first_name || '')
      .input('father_name', mssql.NVarChar, father_name || '')
      .input('grand_name', mssql.NVarChar, grand_name || '')
      .input('family_name', mssql.NVarChar, family_name || '')
      .input('full_name', mssql.NVarChar, full_name)
      .query(`UPDATE Users SET first_name=@first_name, father_name=@father_name,
              grand_name=@grand_name, family_name=@family_name, full_name=@full_name
              WHERE user_id=@user_id`);
    res.json({ message: 'تم الحفظ بنجاح' });
  } catch (err) {
    console.error('patch me error:', err.message);
    res.status(500).json({ error: 'خطأ في الحفظ' });
  }
});

app.post('/api/change-password', authMiddleware, async (req, res) => {
  if (req.user.role === 'admin')
    return res.status(403).json({ error: 'لا يمكن تغيير كلمة مرور الأدمن من هنا' });
  const { old_password, new_password } = req.body;
  if (!old_password || !new_password)
    return res.status(400).json({ error: 'أدخل كلمات المرور' });
  const pwdError = validatePassword(new_password);
  if (pwdError) return res.status(400).json({ error: pwdError });
  try {
    const db = await getPool();
    const result = await db.request()
      .input('user_id', mssql.Int, req.user.user_id)
      .query('SELECT password_hash FROM Users WHERE user_id = @user_id');
    if (!result.recordset.length)
      return res.status(404).json({ error: 'المستخدم غير موجود' });
    const match = await bcrypt.compare(old_password, result.recordset[0].password_hash);
    if (!match)
      return res.status(401).json({ error: 'كلمة المرور القديمة غير صحيحة' });
    const new_hash = await bcrypt.hash(new_password, SALT_ROUNDS);
    await db.request()
      .input('user_id', mssql.Int, req.user.user_id)
      .input('password_hash', mssql.NVarChar, new_hash)
      .query('UPDATE Users SET password_hash=@password_hash WHERE user_id=@user_id');
    res.json({ message: 'تم تغيير كلمة المرور بنجاح' });
  } catch (err) {
    console.error('change-password error:', err.message);
    res.status(500).json({ error: 'خطأ في تغيير كلمة المرور' });
  }
});

app.get('/api/balance', authMiddleware, async (req, res) => {
  if (req.user.role === 'admin')
    return res.json([{ currency: 'YER', balance: 0, account_number: 'ADMIN' }]);
  try {
    const db = await getPool();
    const result = await db.request()
      .input('user_id', mssql.Int, req.user.user_id)
      .query(`SELECT account_number, currency, balance, status
              FROM Accounts WHERE user_id = @user_id
              ORDER BY CASE currency WHEN 'YER' THEN 1 WHEN 'SAR' THEN 2 WHEN 'USD' THEN 3 ELSE 4 END`);
    res.json(result.recordset);
  } catch (err) {
    console.error('balance error:', err.message);
    res.status(500).json({ error: 'خطأ في جلب الرصيد' });
  }
});

// 🌟 جلب المعاملات (شاملة الملاحظة) وتوقيت مكة
app.get('/api/transactions', authMiddleware, async (req, res) => {
  if (req.user.role === 'admin') return res.json([]);
  try {
    const db = await getPool();
    const result = await db.request()
      .input('user_id', mssql.Int, req.user.user_id)
      .query(`SELECT
                t.tx_id AS id,
                t.tx_type, t.amount, t.currency, t.note, t.status, t.created_at, t.ref_number,
                af.account_number AS from_account,
                at2.account_number AS to_account,
                ISNULL(uf.full_name, N'البنك') AS from_name,
                ut.full_name AS to_name
              FROM Transactions t
              LEFT JOIN Accounts af ON af.account_id = t.from_account_id
              LEFT JOIN Accounts at2 ON at2.account_id = t.to_account_id
              LEFT JOIN Users uf ON uf.user_id = af.user_id
              LEFT JOIN Users ut ON ut.user_id = at2.user_id
              WHERE af.user_id = @user_id OR at2.user_id = @user_id
              ORDER BY t.created_at DESC`);
    res.json(result.recordset);
  } catch (err) {
    console.error('transactions error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// 🌟 عملية التحويل (حفظ الملاحظة - note - في قاعدة البيانات)
app.post('/api/transfer', authMiddleware, async (req, res) => {
  if (req.user.role === 'admin')
    return res.status(403).json({ error: 'الأدمن لا ينفذ تحويلات من هنا' });
  const { to_account_number, amount, currency, tx_type, note } = req.body;
  if (!to_account_number || !amount || Number(amount) <= 0)
    return res.status(400).json({ error: 'أدخل رقم الحساب والمبلغ بشكل صحيح' });

  const db = await getPool();
  const transaction = new mssql.Transaction(db);
  try {
    await transaction.begin();

    const fromRes = await new mssql.Request(transaction)
      .input('user_id', mssql.Int, req.user.user_id)
      .input('currency', mssql.NVarChar, currency || 'YER')
      .query('SELECT account_id, balance FROM Accounts WHERE user_id=@user_id AND currency=@currency');
    
    if (!fromRes.recordset.length) {
      await transaction.rollback();
      return res.status(404).json({ error: `ليس لديك حساب بعملة ${currency}` });
    }
    const from = fromRes.recordset[0];
    if (parseFloat(from.balance) < parseFloat(amount)) {
      await transaction.rollback();
      return res.status(400).json({ error: 'الرصيد غير كافٍ' });
    }

    const toRes = await new mssql.Request(transaction)
      .input('account_number', mssql.NVarChar, to_account_number)
      .input('currency', mssql.NVarChar, currency || 'YER')
      .query(`SELECT a.account_id, a.user_id FROM Accounts a
              WHERE a.account_number = @account_number AND a.currency = @currency`);

    let toAccount;
    if (!toRes.recordset.length) {
      const ownerRes = await new mssql.Request(transaction)
        .input('account_number', mssql.NVarChar, to_account_number)
        .query('SELECT user_id FROM Accounts WHERE account_number = @account_number');
      if (!ownerRes.recordset.length) {
        await transaction.rollback();
        return res.status(404).json({ error: 'رقم حساب المستفيد غير موجود' });
      }
      const toUserId = ownerRes.recordset[0].user_id;
      const curAccRes = await new mssql.Request(transaction)
        .input('user_id', mssql.Int, toUserId)
        .input('currency', mssql.NVarChar, currency || 'YER')
        .query('SELECT account_id, user_id FROM Accounts WHERE user_id=@user_id AND currency=@currency');
      if (!curAccRes.recordset.length) {
        await transaction.rollback();
        return res.status(404).json({ error: `المستفيد ليس لديه حساب بعملة ${currency}` });
      }
      toAccount = curAccRes.recordset[0];
    } else {
      toAccount = toRes.recordset[0];
    }

    if (from.account_id === toAccount.account_id) {
      await transaction.rollback();
      return res.status(400).json({ error: 'لا يمكن التحويل لنفس الحساب' });
    }

    // 🌟 حماية من ثغرة Double Spending
    const deductRes = await new mssql.Request(transaction)
      .input('amount', mssql.Decimal(18,2), parseFloat(amount))
      .input('account_id', mssql.Int, from.account_id)
      .query('UPDATE Accounts SET balance=balance-@amount WHERE account_id=@account_id AND balance >= @amount');

    if (deductRes.rowsAffected[0] === 0) {
      await transaction.rollback();
      return res.status(400).json({ error: 'الرصيد غير كافٍ أو حدث خطأ أثناء الخصم' });
    }

    await new mssql.Request(transaction)
      .input('amount', mssql.Decimal(18,2), parseFloat(amount))
      .input('account_id', mssql.Int, toAccount.account_id)
      .query('UPDATE Accounts SET balance=balance+@amount WHERE account_id=@account_id');

    const ref_number = 'TRX-' + Date.now();
    await new mssql.Request(transaction)
      .input('from_account_id', mssql.Int, from.account_id)
      .input('to_account_id', mssql.Int, toAccount.account_id)
      .input('amount', mssql.Decimal(18,2), parseFloat(amount))
      .input('currency', mssql.NVarChar, currency || 'YER')
      .input('tx_type', mssql.NVarChar, tx_type || 'transfer')
      .input('note', mssql.NVarChar, note || '') // 🌟 تخزين الملاحظة هنا
      .input('ref_number', mssql.NVarChar, ref_number)
      .query(`INSERT INTO Transactions (from_account_id, to_account_id, tx_type, amount, currency, note, status, ref_number, created_at)
              VALUES (@from_account_id, @to_account_id, @tx_type, @amount, @currency, @note, 'completed', @ref_number, DATEADD(HOUR, 3, GETUTCDATE()))`);

    await new mssql.Request(transaction)
      .input('user_id', mssql.Int, toAccount.user_id)
      .input('sender_id', mssql.Int, req.user.user_id)
      .input('amount', mssql.Decimal(18,2), parseFloat(amount))
      .input('currency', mssql.NVarChar, currency || 'YER')
      .query(`INSERT INTO Notifications (user_id, sender_id, ntype, amount, currency, status, is_read, created_at)
              VALUES (@user_id, @sender_id, 'transfer', @amount, @currency, 'completed', 0, DATEADD(HOUR, 3, GETUTCDATE()))`);

    await transaction.commit();
    res.json({ message: 'تم التحويل بنجاح', ref_number });
  } catch (err) {
    try { await transaction.rollback(); } catch {}
    console.error('transfer error:', err.message);
    res.status(500).json({ error: 'فشل التحويل — حاول مجدداً' });
  }
});

app.post('/api/exchange', authMiddleware, async (req, res) => {
  if (req.user.role === 'admin')
    return res.status(403).json({ error: 'الأدمن لا ينفذ صرف العملات من هنا' });
  const { from_currency, amount } = req.body;
  if (!from_currency || !amount || Number(amount) <= 0)
    return res.status(400).json({ error: 'أدخل العملة والمبلغ' });
  const rate = rates[from_currency];
  if (!rate) return res.status(400).json({ error: 'عملة غير مدعومة' });
  const yer_amount = parseFloat(amount) * rate;

  const db = await getPool();
  const transaction = new mssql.Transaction(db);
  try {
    await transaction.begin();
    const fromAcc = await new mssql.Request(transaction)
      .input('user_id', mssql.Int, req.user.user_id)
      .input('currency', mssql.NVarChar, from_currency)
      .query('SELECT account_id, balance FROM Accounts WHERE user_id=@user_id AND currency=@currency');
    
    if (!fromAcc.recordset.length) {
      await transaction.rollback();
      return res.status(404).json({ error: `ليس لديك حساب بـ ${from_currency}` });
    }
    const src = fromAcc.recordset[0];
    if (parseFloat(src.balance) < parseFloat(amount)) {
      await transaction.rollback();
      return res.status(400).json({ error: 'الرصيد غير كافٍ' });
    }
    const yerAcc = await new mssql.Request(transaction)
      .input('user_id', mssql.Int, req.user.user_id)
      .query("SELECT account_id FROM Accounts WHERE user_id=@user_id AND currency='YER'");
    
    if (!yerAcc.recordset.length) {
      await transaction.rollback();
      return res.status(404).json({ error: 'ليس لديك حساب ريال يمني' });
    }
    const dst = yerAcc.recordset[0];

    // 🌟 حماية من ثغرة Double Spending
    const deductRes = await new mssql.Request(transaction)
      .input('amount', mssql.Decimal(18,2), parseFloat(amount))
      .input('account_id', mssql.Int, src.account_id)
      .query('UPDATE Accounts SET balance=balance-@amount WHERE account_id=@account_id AND balance >= @amount');
    
    if (deductRes.rowsAffected[0] === 0) {
      await transaction.rollback();
      return res.status(400).json({ error: 'الرصيد غير كافٍ أو حدث خطأ أثناء الخصم' });
    }

    await new mssql.Request(transaction)
      .input('amount', mssql.Decimal(18,2), yer_amount)
      .input('account_id', mssql.Int, dst.account_id)
      .query('UPDATE Accounts SET balance=balance+@amount WHERE account_id=@account_id');
      
    await new mssql.Request(transaction)
      .input('from_account_id', mssql.Int, src.account_id)
      .input('to_account_id', mssql.Int, dst.account_id)
      .input('amount', mssql.Decimal(18,2), parseFloat(amount))
      .input('currency', mssql.NVarChar, from_currency)
      .input('note', mssql.NVarChar, '') // 🌟 جعل الملاحظة فارغة عند المصارفة
      .input('ref_number', mssql.NVarChar, 'EXC-' + Date.now())
      .query(`INSERT INTO Transactions (from_account_id, to_account_id, tx_type, amount, currency, note, status, ref_number, created_at)
              VALUES (@from_account_id, @to_account_id, 'exchange', @amount, @currency, @note, 'completed', @ref_number, DATEADD(HOUR, 3, GETUTCDATE()))`);

    await transaction.commit();
    res.json({ message: 'تم الصرف بنجاح', yer_amount: yer_amount.toFixed(2) });
  } catch (err) {
    try { await transaction.rollback(); } catch {}
    console.error('exchange error:', err.message);
    res.status(500).json({ error: 'فشل الصرف', detail: err.message });
  }
});

app.get('/api/beneficiaries', authMiddleware, async (req, res) => {
  if (req.user.role === 'admin') return res.json([]);
  try {
    const db = await getPool();
    const result = await db.request()
      .input('user_id', mssql.Int, req.user.user_id)
      .query('SELECT * FROM Beneficiaries WHERE user_id=@user_id ORDER BY benef_id DESC');
    res.json(result.recordset);
  } catch (err) {
    console.error('beneficiaries get error:', err.message);
    res.status(500).json({ error: 'خطأ في جلب المستفيدين' });
  }
});

app.post('/api/beneficiaries', authMiddleware, async (req, res) => {
  if (req.user.role === 'admin')
    return res.status(403).json({ error: 'الأدمن لا يضيف مستفيدين من هنا' });
  const { full_name, account_number, currency, nickname } = req.body;
  if (!full_name || !account_number)
    return res.status(400).json({ error: 'أدخل الاسم ورقم الحساب' });
  try {
    const db = await getPool();

    const accCheck = await db.request()
      .input('account_number', mssql.NVarChar, account_number)
      .query('SELECT account_id FROM Accounts WHERE account_number = @account_number');
    if (!accCheck.recordset.length)
      return res.status(404).json({ error: 'رقم الحساب غير موجود في النظام' });

    const selfCheck = await db.request()
      .input('account_number', mssql.NVarChar, account_number)
      .input('user_id', mssql.Int, req.user.user_id)
      .query('SELECT account_id FROM Accounts WHERE account_number=@account_number AND user_id=@user_id');
    if (selfCheck.recordset.length)
      return res.status(400).json({ error: 'لا يمكنك إضافة حسابك الخاص كمستفيد' });

    const dupCheck = await db.request()
      .input('user_id', mssql.Int, req.user.user_id)
      .input('account_number', mssql.NVarChar, account_number)
      .query('SELECT benef_id FROM Beneficiaries WHERE user_id=@user_id AND account_number=@account_number');
    if (dupCheck.recordset.length)
      return res.status(409).json({ error: 'هذا المستفيد مضاف مسبقاً' });

    await db.request()
      .input('user_id', mssql.Int, req.user.user_id)
      .input('full_name', mssql.NVarChar, full_name)
      .input('account_number', mssql.NVarChar, account_number)
      .input('currency', mssql.NVarChar, currency || 'YER')
      .input('nickname', mssql.NVarChar, nickname || '')
      .query(`INSERT INTO Beneficiaries (user_id, full_name, account_number, currency, nickname)
              VALUES (@user_id, @full_name, @account_number, @currency, @nickname)`);
    res.status(201).json({ message: 'تمت الإضافة' });
  } catch (err) {
    console.error('beneficiaries post error:', err.message);
    res.status(500).json({ error: 'خطأ في إضافة المستفيد' });
  }
});

app.delete('/api/beneficiaries/:id', authMiddleware, async (req, res) => {
  try {
    const db = await getPool();
    await db.request()
      .input('benef_id', mssql.Int, parseInt(req.params.id, 10))
      .input('user_id', mssql.Int, req.user.user_id)
      .query('DELETE FROM Beneficiaries WHERE benef_id=@benef_id AND user_id=@user_id');
    res.json({ message: 'تم الحذف' });
  } catch (err) {
    console.error('beneficiaries delete error:', err.message);
    res.status(500).json({ error: 'خطأ في الحذف' });
  }
});

// 🌟 طلب الإيداع (تخزين الملاحظة message)
app.post('/api/deposit-request', authMiddleware, async (req, res) => {
  if (req.user.role === 'admin')
    return res.status(403).json({ error: 'الأدمن لا يرسل طلب إيداع' });
  const { currency, amount, message } = req.body;
  if (!currency || !amount || isNaN(Number(amount)) || Number(amount) <= 0)
    return res.status(400).json({ error: 'أدخل عملة ومبلغ صحيح' });
  try {
    const db = await getPool();
    await db.request()
      .input('user_id', mssql.Int, req.user.user_id)
      .input('currency', mssql.NVarChar, currency)
      .input('amount', mssql.Decimal(18,2), Number(amount))
      .input('message', mssql.NVarChar, message || '') // تخزين رسالة الغرض
      .query(`INSERT INTO DepositRequests (user_id, currency, amount, message, status, created_at)
              VALUES (@user_id, @currency, @amount, @message, 'pending', DATEADD(HOUR, 3, GETUTCDATE()))`);
    res.json({ message: 'تم إرسال طلب الإيداع للأدمن' });
  } catch (err) {
    console.error('deposit-request error:', err.message);
    res.status(500).json({ error: 'خطأ في الخادم: ' + err.message });
  }
});

app.get('/api/notifications', authMiddleware, async (req, res) => {
  if (req.user.role === 'admin') return res.json([]);
  try {
    const db = await getPool();
    const result = await db.request()
      .input('user_id', mssql.Int, req.user.user_id)
      .query(`SELECT TOP 20
                n.notif_id, n.ntype, n.amount, n.currency,
                n.status, n.created_at, n.is_read,
                u.full_name AS sender_name
              FROM Notifications n
              LEFT JOIN Users u ON u.user_id = n.sender_id
              WHERE n.user_id = @user_id
              ORDER BY n.created_at DESC`);
    res.json(result.recordset);
  } catch (err) {
    console.error('notifications error:', err.message);
    res.json([]);
  }
});

app.patch('/api/notifications/read', authMiddleware, async (req, res) => {
  if (req.user.role === 'admin') return res.json({ message: 'ok' });
  try {
    const db = await getPool();
    await db.request()
      .input('user_id', mssql.Int, req.user.user_id)
      .query('UPDATE Notifications SET is_read=1 WHERE user_id=@user_id AND is_read=0');
    res.json({ message: 'تم التحديث' });
  } catch (err) {
    console.error('notifications read error:', err.message);
    res.status(500).json({ error: 'خطأ' });
  }
});

// ------------- مسارات الإدارة (Admin) ------------- //

app.get('/api/admin/users', adminMiddleware, async (req, res) => {
  try {
    const db = await getPool();
    const result = await db.request().query(`
      SELECT
        u.user_id, u.full_name, u.email, u.phone,
        (SELECT a.account_number FROM Accounts a WHERE a.user_id=u.user_id AND a.currency='YER') AS account_number,
        (SELECT a.balance FROM Accounts a WHERE a.user_id=u.user_id AND a.currency='YER') AS balance_YER,
        (SELECT a.balance FROM Accounts a WHERE a.user_id=u.user_id AND a.currency='SAR') AS balance_SAR,
        (SELECT a.balance FROM Accounts a WHERE a.user_id=u.user_id AND a.currency='USD') AS balance_USD,
        (SELECT a.status FROM Accounts a WHERE a.user_id=u.user_id AND a.currency='YER') AS status,
        (SELECT MIN(a.created_at) FROM Accounts a WHERE a.user_id=u.user_id) AS created_at
      FROM Users u
      ORDER BY u.user_id DESC`);
    res.json(result.recordset);
  } catch (err) {
    console.error('admin/users:', err.message);
    res.status(500).json({ error: 'فشل جلب المستخدمين' });
  }
});

// 🌟 جلب المعاملات للأدمن (مع جلب الملاحظة)
app.get('/api/admin/transactions', adminMiddleware, async (req, res) => {
  try {
    const db = await getPool();
    const result = await db.request().query(`
      SELECT
        t.tx_id AS id, t.tx_type, t.amount, t.currency,
        t.note, t.status, t.created_at, t.ref_number,
        fa.account_number AS from_account,
        ta.account_number AS to_account,
        ISNULL(uf.full_name, N'البنك') AS from_name,
        ut.full_name AS to_name
      FROM Transactions t
      LEFT JOIN Accounts fa ON fa.account_id = t.from_account_id
      LEFT JOIN Accounts ta ON ta.account_id = t.to_account_id
      LEFT JOIN Users uf ON uf.user_id = fa.user_id
      LEFT JOIN Users ut ON ut.user_id = ta.user_id
      ORDER BY t.created_at DESC`);
    res.json(result.recordset);
  } catch (err) {
    console.error('admin/transactions error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/admin/deposit-requests', adminMiddleware, async (req, res) => {
  try {
    const db = await getPool();
    const result = await db.request().query(`
      SELECT dr.request_id AS id, dr.currency, dr.amount, dr.message,
             dr.status, dr.created_at, u.full_name, u.email
      FROM DepositRequests dr
      JOIN Users u ON u.user_id = dr.user_id
      ORDER BY dr.created_at DESC`);
    res.json(result.recordset);
  } catch (err) {
    console.error('admin/deposit-requests:', err.message);
    res.status(500).json({ error: 'فشل جلب الطلبات' });
  }
});

app.patch('/api/admin/users/:id/balance', adminMiddleware, async (req, res) => {
  const { amount, currency, notify } = req.body;
  if (amount === undefined || amount === null || Number(amount) === 0)
    return res.status(400).json({ error: 'أدخل المبلغ' });
  try {
    const db = await getPool();
    const targetId = parseInt(req.params.id, 10);

    const affected = await db.request()
      .input('user_id', mssql.Int, targetId)
      .input('currency', mssql.NVarChar, currency || 'YER')
      .input('amount', mssql.Decimal(18,2), Number(amount))
      .query(`UPDATE Accounts SET balance=balance+@amount
              WHERE user_id=@user_id AND currency=@currency`);

    if (affected.rowsAffected[0] === 0) {
      const accNum = generateAccountNumber();
      await db.request()
        .input('user_id', mssql.Int, targetId)
        .input('account_number', mssql.NVarChar, accNum)
        .input('currency', mssql.NVarChar, currency || 'YER')
        .input('amount', mssql.Decimal(18,2), Number(amount))
        .query(`INSERT INTO Accounts (user_id, account_number, balance, currency)
                VALUES (@user_id, @account_number, @amount, @currency)`);
    }

    if (notify) {
      const absAmount = Math.abs(Number(amount));
      const isAdd = Number(amount) > 0;
      try {
        await db.request()
          .input('user_id', mssql.Int, targetId)
          .input('sender_id', mssql.Int, req.user.user_id)
          .input('amount', mssql.Decimal(18,2), absAmount)
          .input('currency', mssql.NVarChar, currency || 'YER')
          .input('status', mssql.NVarChar, isAdd ? 'credit' : 'debit')
          .query(`INSERT INTO Notifications (user_id, sender_id, ntype, amount, currency, status, is_read, created_at)
                  VALUES (@user_id, @sender_id, 'admin_balance', @amount, @currency, @status, 0, DATEADD(HOUR, 3, GETUTCDATE()))`);
      } catch (notifErr) {
        console.error('❌ خطأ في حفظ الإشعار:', notifErr.message);
      }
    }

    res.json({ message: 'تم تعديل الرصيد' });
  } catch (err) {
    console.error('admin balance error:', err.message);
    res.status(500).json({ error: 'خطأ في تعديل الرصيد' });
  }
});

app.delete('/api/admin/users/:id', adminMiddleware, async (req, res) => {
  const user_id = parseInt(req.params.id, 10);
  if (!user_id) return res.status(400).json({ error: 'معرّف المستخدم غير صحيح' });
  try {
    const db = await getPool();
    await db.request().input('user_id', mssql.Int, user_id)
      .query('DELETE FROM Notifications WHERE user_id=@user_id OR sender_id=@user_id');
    await db.request().input('user_id', mssql.Int, user_id)
      .query('DELETE FROM Beneficiaries WHERE user_id=@user_id');
    await db.request().input('user_id', mssql.Int, user_id)
      .query('DELETE FROM DepositRequests WHERE user_id=@user_id');
    await db.request().input('user_id', mssql.Int, user_id)
      .query(`DELETE FROM Transactions
              WHERE from_account_id IN (SELECT account_id FROM Accounts WHERE user_id=@user_id)
                 OR to_account_id IN (SELECT account_id FROM Accounts WHERE user_id=@user_id)`);
    await db.request().input('user_id', mssql.Int, user_id)
      .query('DELETE FROM Accounts WHERE user_id=@user_id');
    await db.request().input('user_id', mssql.Int, user_id)
      .query('DELETE FROM Users WHERE user_id=@user_id');
    console.log(`🗑️ تم حذف المستخدم ${user_id} بالكامل`);
    res.json({ message: 'تم حذف الحساب بالكامل' });
  } catch (err) {
    console.error('delete user error:', err.message);
    res.status(500).json({ error: 'فشل الحذف', detail: err.message });
  }
});

// 🌟 موافقة الأدمن على الإيداع وتسجيل الملاحظة وتوقيت مكة
app.post('/api/admin/deposit-requests/:id/approve', adminMiddleware, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  try {
    const db = await getPool();
    // 1. جلب بيانات طلب الإيداع
    const r = await db.request().input('id', mssql.Int, id)
      .query("SELECT * FROM DepositRequests WHERE request_id=@id AND status='pending'");
    
    if (!r.recordset.length)
      return res.status(404).json({ error: 'الطلب غير موجود أو تمت معالجته' });
    
    const dep = r.recordset[0];

    // 2. البحث عن حساب العميل بالعملة المطلوبة
    const accRes = await db.request()
      .input('user_id', mssql.Int, dep.user_id)
      .input('currency', mssql.NVarChar, dep.currency)
      .query('SELECT account_id FROM Accounts WHERE user_id=@user_id AND currency=@currency');

    let targetAccountId;
    if (accRes.recordset.length > 0) {
      targetAccountId = accRes.recordset[0].account_id;
      // تحديث الرصيد
      await db.request()
        .input('amount', mssql.Decimal(18,2), dep.amount)
        .input('account_id', mssql.Int, targetAccountId)
        .query('UPDATE Accounts SET balance=balance+@amount WHERE account_id=@account_id');
    } else {
      // إنشاء حساب جديد إذا لم يكن موجوداً
      const newAccNum = 'BB-' + dep.currency + '-' + Date.now();
      const newAcc = await db.request()
        .input('user_id', mssql.Int, dep.user_id)
        .input('account_number', mssql.NVarChar, newAccNum)
        .input('currency', mssql.NVarChar, dep.currency)
        .input('amount', mssql.Decimal(18,2), dep.amount)
        .query(`INSERT INTO Accounts (user_id, account_number, balance, currency)
                OUTPUT INSERTED.account_id
                VALUES (@user_id, @account_number, @amount, @currency)`);
      targetAccountId = newAcc.recordset[0].account_id;
    }

    // 🌟 تسجيل العملية في جدول Transactions وتخزين الملاحظة المكتوبة في الطلب
    const ref_number = 'DEP-' + Date.now();
    const finalNote = dep.message ? `إيداع معتمد: ${dep.message}` : 'إيداع معتمد';
    
    await db.request()
      .input('to_account_id', mssql.Int, targetAccountId)
      .input('amount', mssql.Decimal(18,2), dep.amount)
      .input('currency', mssql.NVarChar, dep.currency)
      .input('note', mssql.NVarChar, finalNote)
      .input('ref_number', mssql.NVarChar, ref_number)
      .query(`INSERT INTO Transactions (from_account_id, to_account_id, tx_type, amount, currency, note, status, ref_number, created_at)
              VALUES (NULL, @to_account_id, 'deposit', @amount, @currency, @note, 'completed', @ref_number, DATEADD(HOUR, 3, GETUTCDATE()))`);

    // 3. تحديث حالة الطلب
    await db.request().input('id', mssql.Int, id)
      .query("UPDATE DepositRequests SET status='approved' WHERE request_id=@id");

    // 🌟 إرسال الإشعار للعميل
    await db.request()
      .input('user_id', mssql.Int, dep.user_id)
      .input('amount', mssql.Decimal(18,2), dep.amount)
      .input('currency', mssql.NVarChar, dep.currency)
      .query(`INSERT INTO Notifications (user_id, ntype, amount, currency, status, is_read, created_at)
              VALUES (@user_id, 'deposit', @amount, @currency, 'approved', 0, DATEADD(HOUR, 3, GETUTCDATE()))`);

    res.json({ message: '✅ تمت الموافقة، أُضيف المبلغ وسُجلت العملية' });
  } catch (err) {
    console.error('approve error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/admin/deposit-requests/:id/reject', adminMiddleware, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  try {
    const db = await getPool();
    const r = await db.request().input('id', mssql.Int, id)
      .query("SELECT * FROM DepositRequests WHERE request_id=@id AND status='pending'");
    if (!r.recordset.length)
      return res.status(404).json({ error: 'الطلب غير موجود أو تمت معالجته' });
    const dep = r.recordset[0];
    await db.request().input('id', mssql.Int, id)
      .query("UPDATE DepositRequests SET status='rejected' WHERE request_id=@id");
    await db.request()
      .input('user_id', mssql.Int, dep.user_id)
      .input('amount', mssql.Decimal(18,2), dep.amount)
      .input('currency', mssql.NVarChar, dep.currency)
      .query(`INSERT INTO Notifications (user_id, ntype, amount, currency, status, is_read, created_at)
              VALUES (@user_id, 'deposit', @amount, @currency, 'rejected', 0, DATEADD(HOUR, 3, GETUTCDATE()))`);
    res.json({ message: '❌ تم رفض الطلب' });
  } catch (err) {
    console.error('reject error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, async () => {
  try {
    await getPool();
    console.log(`✅ السيرفر شغّال على http://localhost:${PORT}`);
    console.log('✅ قاعدة البيانات متصلة');
  } catch (err) {
    console.error('❌ فشل الاتصال بقاعدة البيانات:', err.message);
  }
});

process.on('uncaughtException', err => console.error('UNCAUGHT:', err));