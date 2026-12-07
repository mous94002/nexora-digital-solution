const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
require('dotenv').config();

const app = express();
app.use(express.json());
app.use(express.static(__dirname));

const CONFIG_FILE = path.join(__dirname, 'nexora_admin_config.json');
const STATE_FILE = path.join(__dirname, 'nexora_store_state.json');

const PERMANENT_ADMIN_USERNAME = 'MOUS94002';
const PERMANENT_ADMIN_GMAIL = 'ecurrencyexchanger2023@gmail.com';
const DEFAULT_PLAIN_PASSWORD = 'Moushumi21@';
const DEFAULT_TOTP_SECRET = 'O6ZMIBPFU7VRNKXG7C33YJVMLOAVB4HC';

function hashPassword(plain) {
  return crypto.createHash('sha256').update(String(plain || '')).digest('hex').toLowerCase();
}

function loadAdminConfig() {
  const fallback = {
    username: PERMANENT_ADMIN_USERNAME,
    gmail: PERMANENT_ADMIN_GMAIL,
    passwordHash: hashPassword(process.env.ADMIN_PASSWORD || DEFAULT_PLAIN_PASSWORD),
    totpSecret: String(process.env.ADMIN_TOTP_SECRET || DEFAULT_TOTP_SECRET)
      .replace(/[^A-Z2-7]/gi, '')
      .toUpperCase(),
    issuer: String(process.env.ADMIN_ISSUER || 'NEXORA-ADMIN')
  };

  try {
    if (fs.existsSync(CONFIG_FILE)) {
      const saved = JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8'));
      return {
        ...fallback,
        username: PERMANENT_ADMIN_USERNAME,
        gmail: PERMANENT_ADMIN_GMAIL,
        passwordHash: saved.passwordHash || fallback.passwordHash,
        totpSecret: saved.totpSecret || fallback.totpSecret,
        issuer: saved.issuer || fallback.issuer
      };
    }
  } catch (err) {
    console.error('Admin config read error:', err.message);
  }

  saveAdminConfig(fallback);
  return fallback;
}

function saveAdminConfig(cfg) {
  const payload = {
    username: PERMANENT_ADMIN_USERNAME,
    gmail: PERMANENT_ADMIN_GMAIL,
    passwordHash: cfg.passwordHash,
    totpSecret: cfg.totpSecret,
    issuer: cfg.issuer || 'NEXORA-ADMIN'
  };
  fs.writeFileSync(CONFIG_FILE, JSON.stringify(payload, null, 2), 'utf8');
}

function loadStoreState() {
  const fallback = {
    users: {},
    notices: [],
    gifts: []
  };
  try {
    if (fs.existsSync(STATE_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
      return {
        users: parsed.users && typeof parsed.users === 'object' ? parsed.users : {},
        notices: Array.isArray(parsed.notices) ? parsed.notices : [],
        gifts: Array.isArray(parsed.gifts) ? parsed.gifts : []
      };
    }
  } catch (err) {
    console.error('Store state read error:', err.message);
  }
  saveStoreState(fallback);
  return fallback;
}

function saveStoreState(state) {
  fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), 'utf8');
}

let adminCfg = loadAdminConfig();
let storeState = loadStoreState();

const adminResetChallenges = new Map();
const activeAdminSessions = new Map();

function base32Decode(str) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = String(str || '').toUpperCase().replace(/=+$/, '').replace(/[^A-Z2-7]/g, '');
  let bits = '';
  for (let i = 0; i < clean.length; i++) {
    const val = alphabet.indexOf(clean[i]);
    if (val !== -1) bits += val.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

function generateTotp(secretBase32, offset = 0) {
  const key = base32Decode(secretBase32);
  const counter = Math.floor(Date.now() / 1000 / 30) + offset;
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', key).update(buf).digest();
  const o = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[o] & 0x7f) << 24) |
    ((hmac[o + 1] & 0xff) << 16) |
    ((hmac[o + 2] & 0xff) << 8) |
    (hmac[o + 3] & 0xff);
  return String(code % 1000000).padStart(6, '0');
}

function verifyTotp(secretBase32, token, window = 1) {
  const clean = String(token || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(clean)) return false;
  for (let i = -window; i <= window; i++) {
    if (generateTotp(secretBase32, i) === clean) return true;
  }
  return false;
}

async function sendRecoveryMail(otp, verifyLink, purpose) {
  const subject = purpose === '2STEP_RECOVER'
    ? 'NEXORA 2-Step Authenticator Recovery OTP & Link (MOUS94002)'
    : 'NEXORA Password Reset OTP & Verification Link (MOUS94002)';

  const html = `
    <div style="font-family:Arial,sans-serif;padding:18px;max-width:520px;border:1px solid #eee;border-radius:12px">
      <h2 style="margin-top:0;color:#111">${subject}</h2>
      <p>Requested for Single Admin: <strong>${PERMANENT_ADMIN_USERNAME}</strong></p>
      <p>Your 6-digit OTP code (valid 10 minutes):</p>
      <div style="font-size:28px;font-weight:bold;letter-spacing:6px;padding:10px 16px;background:#fff4e6;border:1px solid #ffd8a8;border-radius:8px;display:inline-block">${otp}</div>
      <p style="margin-top:16px">Or click the verification link below to verify immediately:</p>
      <p><a href="${verifyLink}" style="display:inline-block;padding:10px 16px;background:#0b7285;color:#fff;text-decoration:none;border-radius:8px;font-weight:bold">Click Here to Verify</a></p>
      <p style="font-size:12px;color:#666;word-break:break-all">Link: ${verifyLink}</p>
    </div>
  `;

  if (process.env.RESEND_API_KEY && process.env.MAIL_FROM) {
    await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${process.env.RESEND_API_KEY}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        from: process.env.MAIL_FROM,
        to: [PERMANENT_ADMIN_GMAIL],
        subject,
        html
      })
    });
  } else {
    console.log(`[SINGLE GMAIL DISPATCH -> ${PERMANENT_ADMIN_GMAIL}] OTP: ${otp} | Link: ${verifyLink}`);
  }
}

function requireAdminSession(req, res, next) {
  const authHeader = String(req.headers.authorization || '');
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const session = activeAdminSessions.get(token);
  if (!session || session.expiresAt < Date.now()) {
    return res.status(401).json({ ok: false, message: 'Admin session expired. Please login again.' });
  }
  req.adminSession = session;
  next();
}

app.get('/api/health', (req, res) => {
  res.json({ ok: true, service: 'NEXORA DIGITAL SOLUTION', admin: PERMANENT_ADMIN_USERNAME });
});

app.post('/api/admin/login', (req, res) => {
  const { username, password, totpCode } = req.body || {};
  const u = String(username || '').trim();
  const pHash = hashPassword(password);

  if (u !== PERMANENT_ADMIN_USERNAME || pHash !== adminCfg.passwordHash) {
    return res.status(401).json({ ok: false, message: 'Only MOUS94002 with valid password can log in.' });
  }

  if (!verifyTotp(adminCfg.totpSecret, totpCode, 1)) {
    return res.status(401).json({ ok: false, message: 'Invalid 6-digit Google Authenticator code.' });
  }

  const token = crypto.randomBytes(32).toString('hex');
  activeAdminSessions.set(token, {
    username: PERMANENT_ADMIN_USERNAME,
    expiresAt: Date.now() + 60 * 60 * 1000
  });

  return res.json({
    ok: true,
    token,
    adminUsername: PERMANENT_ADMIN_USERNAME,
    adminGmail: PERMANENT_ADMIN_GMAIL
  });
});

app.post('/api/admin/request-recovery', async (req, res) => {
  const { email, purpose } = req.body || {};
  const targetEmail = String(email || '').trim().toLowerCase();

  if (targetEmail !== PERMANENT_ADMIN_GMAIL) {
    return res.status(403).json({
      ok: false,
      message: `OTP & verification link can ONLY be sent to ${PERMANENT_ADMIN_GMAIL}.`
    });
  }

  const otp = String(crypto.randomInt(100000, 999999));
  const linkToken = crypto.randomBytes(24).toString('hex');
  const baseUrl = process.env.APP_BASE_URL || `${req.protocol}://${req.get('host')}`;
  const verifyLink = `${baseUrl}/api/admin/verify-email-link?token=${linkToken}`;

  adminResetChallenges.set(linkToken, {
    email: PERMANENT_ADMIN_GMAIL,
    otp,
    purpose: purpose === '2STEP_RECOVER' ? '2STEP_RECOVER' : 'PASSWORD_RESET',
    verified: false,
    expiresAt: Date.now() + 10 * 60 * 1000
  });

  await sendRecoveryMail(otp, verifyLink, purpose);

  return res.json({
    ok: true,
    linkToken,
    message: `OTP & verification link sent to ${PERMANENT_ADMIN_GMAIL}.`,
    previewOtp: process.env.RESEND_API_KEY ? undefined : otp,
    previewLink: process.env.RESEND_API_KEY ? undefined : verifyLink
  });
});

app.get('/api/admin/verify-email-link', (req, res) => {
  const token = String(req.query.token || '').trim();
  const entry = adminResetChallenges.get(token);

  if (!entry || entry.expiresAt < Date.now()) {
    return res.status(400).send('<h3>Verification link expired or invalid.</h3><p>Please request a new reset link/OTP.</p>');
  }

  entry.verified = true;
  adminResetChallenges.set(token, entry);

  return res.send(`
    <div style="font-family:sans-serif;padding:24px;text-align:center">
      <h2 style="color:#0b7285">Email Verified Successfully!</h2>
      <p>Your single admin email <strong>${PERMANENT_ADMIN_GMAIL}</strong> is verified.</p>
      <p>Return to the Admin Gate panel and set your new password or 2-Step Authenticator key.</p>
      <script>
        if (window.opener) {
          window.opener.postMessage({ type: 'NEXORA_EMAIL_VERIFIED', token: '${token}' }, '*');
        }
      </script>
    </div>
  `);
});

app.post('/api/admin/complete-reset', (req, res) => {
  const { linkToken, otp, newPassword, newTotpSecret, verifyTotpCodeInput } = req.body || {};
  const entry = adminResetChallenges.get(String(linkToken || '').trim());

  if (!entry || entry.expiresAt < Date.now()) {
    return res.status(400).json({ ok: false, message: 'Reset session expired. Request a new OTP/link.' });
  }

  const otpValid = otp && String(otp).trim() === entry.otp;
  if (!entry.verified && !otpValid) {
    return res.status(400).json({ ok: false, message: 'Click the verification link in Gmail or enter the valid 6-digit OTP first.' });
  }

  if (newPassword) {
    if (String(newPassword).length < 8) {
      return res.status(400).json({ ok: false, message: 'New password must be at least 8 characters.' });
    }
    adminCfg.passwordHash = hashPassword(newPassword);
  }

  if (newTotpSecret) {
    const cleanSecret = String(newTotpSecret).replace(/[^A-Z2-7]/gi, '').toUpperCase();
    if (!/^[A-Z2-7]{16,}$/.test(cleanSecret)) {
      return res.status(400).json({ ok: false, message: 'Invalid Base32 2-Step setup key.' });
    }
    if (!verifyTotp(cleanSecret, verifyTotpCodeInput, 1)) {
      return res.status(400).json({ ok: false, message: 'Enter the 6-digit Google Authenticator code generated from the new key.' });
    }
    adminCfg.totpSecret = cleanSecret;
  }

  saveAdminConfig(adminCfg);
  adminResetChallenges.delete(String(linkToken || '').trim());

  return res.json({ ok: true, message: 'Admin credentials / 2-Step verification updated permanently.' });
});

app.post('/api/admin/save-2fa', (req, res) => {
  const { username, password, newTotpSecret, totpCode } = req.body || {};
  if (String(username || '').trim() !== PERMANENT_ADMIN_USERNAME || hashPassword(password) !== adminCfg.passwordHash) {
    return res.status(401).json({ ok: false, message: 'Verify MOUS94002 and current password first.' });
  }
  const cleanSecret = String(newTotpSecret || '').replace(/[^A-Z2-7]/gi, '').toUpperCase();
  if (!/^[A-Z2-7]{16,}$/.test(cleanSecret)) {
    return res.status(400).json({ ok: false, message: 'Invalid setup key.' });
  }
  if (!verifyTotp(cleanSecret, totpCode, 1)) {
    return res.status(400).json({ ok: false, message: '6-digit code did not match the setup key.' });
  }
  adminCfg.totpSecret = cleanSecret;
  saveAdminConfig(adminCfg);
  return res.json({ ok: true, message: '2-Step Verification (Google Authenticator) saved.' });
});

app.get('/api/admin/state', requireAdminSession, (req, res) => {
  res.json({ ok: true, state: storeState });
});

app.post('/api/admin/user-control', requireAdminSession, (req, res) => {
  const { userId, action, balanceDelta } = req.body || {};
  const id = String(userId || '').trim();
  if (!id) return res.status(400).json({ ok: false, message: 'User ID is required.' });

  const current = storeState.users[id] || {
    userId: id,
    banned: false,
    locked: false,
    withdrawLocked: false,
    balance: 0
  };

  if (action === 'BAN') current.banned = true;
  if (action === 'UNBAN') current.banned = false;
  if (action === 'LOCK') current.locked = true;
  if (action === 'UNLOCK') current.locked = false;
  if (action === 'WITHDRAW_LOCK') current.withdrawLocked = true;
  if (action === 'WITHDRAW_UNLOCK') current.withdrawLocked = false;
  if (typeof balanceDelta === 'number' && !Number.isNaN(balanceDelta)) {
    current.balance = Number((current.balance + balanceDelta).toFixed(2));
  }

  storeState.users[id] = current;
  saveStoreState(storeState);
  res.json({ ok: true, user: current });
});

app.post('/api/admin/notice', requireAdminSession, (req, res) => {
  const { targetUserId, title, message } = req.body || {};
  if (!title || !message) {
    return res.status(400).json({ ok: false, message: 'Title and message are required.' });
  }
  const notice = {
    id: crypto.randomBytes(6).toString('hex'),
    targetUserId: String(targetUserId || 'ALL').trim() || 'ALL',
    title: String(title).trim(),
    message: String(message).trim(),
    createdAt: new Date().toISOString()
  };
  storeState.notices.unshift(notice);
  saveStoreState(storeState);
  res.json({ ok: true, notice });
});

app.post('/api/admin/gift-box', requireAdminSession, (req, res) => {
  const { targetUserId, label, rewardAmount } = req.body || {};
  const amount = Number(rewardAmount || 0);
  if (!label || Number.isNaN(amount) || amount <= 0) {
    return res.status(400).json({ ok: false, message: 'Valid gift label and positive rewardAmount are required.' });
  }
  const gift = {
    id: crypto.randomBytes(6).toString('hex'),
    targetUserId: String(targetUserId || 'ALL').trim() || 'ALL',
    label: String(label).trim(),
    rewardAmount: Number(amount.toFixed(2)),
    claimedBy: [],
    createdAt: new Date().toISOString()
  };
  storeState.gifts.unshift(gift);
  saveStoreState(storeState);
  res.json({ ok: true, gift });
});

app.get('/api/user/:userId/status', (req, res) => {
  const id = String(req.params.userId || '').trim();
  if (!id) return res.status(400).json({ ok: false, message: 'User ID is required.' });

  const user = storeState.users[id] || {
    userId: id,
    banned: false,
    locked: false,
    withdrawLocked: false,
    balance: 0
  };

  const notices = (storeState.notices || []).filter(
    (n) => n.targetUserId === 'ALL' || n.targetUserId === id
  );

  const gifts = (storeState.gifts || []).filter(
    (g) => g.targetUserId === 'ALL' || g.targetUserId === id
  );

  res.json({ ok: true, user, notices, gifts });
});

app.post('/api/user/:userId/claim-gift', (req, res) => {
  const id = String(req.params.userId || '').trim();
  const { giftId } = req.body || {};
  if (!id || !giftId) {
    return res.status(400).json({ ok: false, message: 'User ID and Gift ID are required.' });
  }

  const gift = (storeState.gifts || []).find((g) => g.id === String(giftId).trim());
  if (!gift) return res.status(404).json({ ok: false, message: 'Gift box not found.' });
  if (gift.targetUserId !== 'ALL' && gift.targetUserId !== id) {
    return res.status(403).json({ ok: false, message: 'This gift box is not for your User ID.' });
  }

  gift.claimedBy = Array.isArray(gift.claimedBy) ? gift.claimedBy : [];
  if (gift.claimedBy.includes(id)) {
    return res.status(400).json({ ok: false, message: 'You have already claimed this gift box.' });
  }

  const current = storeState.users[id] || {
    userId: id,
    banned: false,
    locked: false,
    withdrawLocked: false,
    balance: 0
  };

  if (current.banned || current.locked) {
    return res.status(403).json({ ok: false, message: 'Account is banned or locked.' });
  }

  gift.claimedBy.push(id);
  current.balance = Number((current.balance + Number(gift.rewardAmount || 0)).toFixed(2));
  storeState.users[id] = current;
  saveStoreState(storeState);

  res.json({ ok: true, claimedAmount: gift.rewardAmount, balance: current.balance });
});

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`NEXORA DIGITAL SOLUTION server running on port ${PORT}`);
});


