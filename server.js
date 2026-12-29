const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const http = require('http');
const { Server: SocketIOServer } = require('socket.io');
const { createClient } = require('@libsql/client');
const multer = require('multer');
const certRender = require('./lib/certificate-render');   // certificate fonts/colours (falls back to Jimp if missing)
const webpush = require('web-push');
const Jimp = require('jimp');

const app = express();
// Render (like virtually every PaaS) terminates HTTPS at a proxy and forwards
// requests to this app over plain HTTP internally, signaling the original
// protocol via X-Forwarded-Proto. Without this line, Express can't tell the
// request was actually HTTPS, so it refuses to send the `secure` session
// cookie at all — which breaks login completely, for everyone, since the
// browser never receives a session cookie to log in with.
app.set('trust proxy', 1);
const httpServer = http.createServer(app);
const io = new SocketIOServer(httpServer);
const PORT = process.env.PORT || 3000;

// ---------- Security helpers ----------
// Escapes text before it is put into HTML that the server builds itself
// (login / verify / reset-password pages).
function htmlEsc(v) {
    const map = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };
    return String(v == null ? '' : v).replace(/[&<>"'`]/g, (c) => map[c]);
}
// encodeURIComponent leaves ' untouched, which would break out of a '...' JS string.
function urlParamSafe(v) {
    return encodeURIComponent(String(v == null ? '' : v)).replace(/'/g, '%27');
}
// Constant-time comparison for secrets / codes (hashing first hides the length too).
function safeEqual(a, b) {
    const ha = crypto.createHash('sha256').update(String(a == null ? '' : a)).digest();
    const hb = crypto.createHash('sha256').update(String(b == null ? '' : b)).digest();
    return crypto.timingSafeEqual(ha, hb);
}
// Best guess at the real visitor IP. The site sits behind Cloudflare and Render, where
// req.ip can be a proxy address, so prefer the header Cloudflare sets.
function clientIp(req) {
    return String(req.get('cf-connecting-ip') || req.ip || 'unknown');
}

// ---------- Small in-memory rate limiter ----------
// Counts events per (bucket, key) inside a sliding window. In memory is fine here:
// one Render instance, and a restart only forgives people, it never locks anyone out.
const rl = (() => {
    const store = new Map();   // "bucket|key" -> { hits: [timestamps], windowMs }
    const id = (bucket, key) => bucket + '|' + key;
    function live(entry, windowMs, now) {
        entry.windowMs = windowMs;
        while (entry.hits.length && now - entry.hits[0] > windowMs) entry.hits.shift();
        return entry.hits.length;
    }
    const api = {
        count(bucket, key, windowMs) {
            const e = store.get(id(bucket, key));
            return e ? live(e, windowMs, Date.now()) : 0;
        },
        isBlocked(bucket, key, max, windowMs) { return api.count(bucket, key, windowMs) >= max; },
        record(bucket, key, windowMs) {
            const k = id(bucket, key);
            let e = store.get(k);
            if (!e) { e = { hits: [], windowMs }; store.set(k, e); }
            live(e, windowMs, Date.now());
            e.hits.push(Date.now());
        },
        // Records this hit and tells whether it went over the limit.
        hit(bucket, key, max, windowMs) {
            api.record(bucket, key, windowMs);
            return api.count(bucket, key, windowMs) > max;
        },
        reset(bucket, key) { store.delete(id(bucket, key)); }
    };
    setInterval(() => {
        const now = Date.now();
        for (const [k, e] of store) if (!live(e, e.windowMs, now)) store.delete(k);
    }, 5 * 60 * 1000).unref();
    return api;
})();

// Express middleware version for JSON API routes.
function limit(bucket, max, windowMs, keyFn) {
    return (req, res, next) => {
        const key = keyFn ? keyFn(req) : clientIp(req);
        if (rl.hit(bucket, key, max, windowMs)) {
            res.set('Retry-After', String(Math.ceil(windowMs / 1000)));
            return res.status(429).json({ error: "Juda ko'p urinish. Birozdan so'ng qayta urinib ko'ring." });
        }
        next();
    };
}

// ---------- Web Push (real OS/browser-level notifications, not email/Telegram) ----------
// Keys come ONLY from the environment (Render > Environment). Generate a fresh pair with:
//     npx web-push generate-vapid-keys
// Never put them in the code: whoever has the private key can send push messages as the site.
// Changing the keys means every user has to re-enable notifications once.
const VAPID_PUBLIC_KEY = (process.env.VAPID_PUBLIC_KEY || '').trim();
const VAPID_PRIVATE_KEY = (process.env.VAPID_PRIVATE_KEY || '').trim();
let PUSH_ENABLED = !!(VAPID_PUBLIC_KEY && VAPID_PRIVATE_KEY);
if (PUSH_ENABLED) {
    // A wrongly pasted key must switch push off, never stop the whole site from starting.
    try {
        webpush.setVapidDetails('mailto:support@birmillat.uz', VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY);
    } catch (err) {
        PUSH_ENABLED = false;
        console.error('WARNING: VAPID keys are invalid (' + err.message + ') - web push notifications are disabled. Generate a fresh pair with: npx web-push generate-vapid-keys');
    }
} else {
    console.warn('WARNING: VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY are not set - web push notifications are disabled.');
}

// In-memory storage is fine here — screenshots are forwarded straight to
// Telegram and never written to disk or the database.
const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 10 * 1024 * 1024 } // Telegram's own sendPhoto limit is 10MB
});

// Certificate designs are bigger than screenshots (an A4 design at 300 dpi is several MB).
const certUpload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 12 * 1024 * 1024, files: 1 }
});
if (certRender.isAvailable()) certRender.registerFonts();
else console.warn('WARNING: @napi-rs/canvas is not installed - certificates use the basic font only. Run: npm install');

// ---------- Database setup (Turso / libSQL) ----------
// These two values come from Render's Environment tab — never hardcode them here.
const db = createClient({
    url: process.env.TURSO_DATABASE_URL,
    authToken: process.env.TURSO_AUTH_TOKEN
});

// Ensure tables exist. This runs every boot but is safe (CREATE TABLE IF NOT EXISTS).
async function initDb() {
    await db.execute(`
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT,
            name TEXT,
            bio TEXT,
            interests TEXT DEFAULT '[]'
        )
    `);

    // Add email + verification columns for existing databases that predate this feature.
    // ALTER TABLE ADD COLUMN can't add UNIQUE directly, so uniqueness is enforced
    // separately below via a unique index (which allows multiple NULLs, so old
    // accounts without an email yet don't conflict with each other).
    try { await db.execute(`ALTER TABLE users ADD COLUMN email TEXT`); } catch (e) {}
    try { await db.execute(`ALTER TABLE users ADD COLUMN is_verified INTEGER DEFAULT 0`); } catch (e) {}
    await db.execute(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users (email)`);
    // Telegram account linking — lets us DM individual users notifications
    // (likes, messages, event joins) rather than only ever messaging the admin.
    try { await db.execute(`ALTER TABLE users ADD COLUMN telegram_chat_id TEXT`); } catch (e) {}
    try { await db.execute(`ALTER TABLE users ADD COLUMN telegram_link_token TEXT`); } catch (e) {}
    try { await db.execute(`ALTER TABLE users ADD COLUMN telegram_link_token_expires INTEGER`); } catch (e) {}
    // Phone-based registration (verified via the Telegram bot instead of SMS).
    try { await db.execute(`ALTER TABLE users ADD COLUMN phone TEXT`); } catch (e) {}
    await db.execute(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_phone ON users (phone)`);
    // "Continue with Google / Apple": the provider's stable account id for each user.
    try { await db.execute(`ALTER TABLE users ADD COLUMN google_id TEXT`); } catch (e) {}
    try { await db.execute(`ALTER TABLE users ADD COLUMN apple_id TEXT`); } catch (e) {}
    await db.execute(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_id ON users (google_id)`);
    await db.execute(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_apple_id ON users (apple_id)`);
    // Opt-in flag: only members who explicitly turn this on (Profil sozlamalari)
    // can appear in the logged-out landing page's public "showcase" preview.
    // Default is off — nobody's photo/bio is public until they choose it.
    try { await db.execute(`ALTER TABLE users ADD COLUMN showcase_public INTEGER DEFAULT 0`); } catch (e) {}

    // "Looking for" — a single short line a user can set on their profile
    // (e.g. "IELTS speaking partner"), rate-limited to one change per 7 days
    // so it doesn't turn into a second bio that gets edited constantly.
    try { await db.execute(`ALTER TABLE users ADD COLUMN looking_for TEXT`); } catch (e) {}
    try { await db.execute(`ALTER TABLE users ADD COLUMN looking_for_updated_at INTEGER`); } catch (e) {}

    // Self-confirmed "I follow the official channel" flag — required, along
    // with a working notification channel, before registering for an event.
    // Not programmatically verified (Telegram's API only exposes channel
    // membership checks to bots that are admins of that channel), so this is
    // an honest checkbox, not a guarantee.
    try { await db.execute(`ALTER TABLE users ADD COLUMN followed_channel_at INTEGER`); } catch (e) {}

    // Activity badges — small earned indicators shown next to a user's name.
    // Recomputed periodically rather than stored as a static flag, since
    // "active" status should be able to fade if someone stops participating
    // just as easily as it was earned (see recomputeBadgesForUser).
    await db.execute(`
        CREATE TABLE IF NOT EXISTS user_badges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            badge TEXT NOT NULL,
            earned_at INTEGER NOT NULL,
            UNIQUE(user_id, badge)
        )
    `);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_user_badges_user ON user_badges (user_id)`);

    // Certificate templates: a background image (uploaded via the bot) plus
    // where on it the recipient's name gets printed. name_x_pct/name_y_pct
    // are percentages (0-100) of the image's width/height, not pixels, so
    // the same position config makes sense regardless of the image's actual
    // resolution.
    await db.execute(`
        CREATE TABLE IF NOT EXISTS certificate_templates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            image_url TEXT NOT NULL,
            name_x_pct REAL NOT NULL DEFAULT 50,
            name_y_pct REAL NOT NULL DEFAULT 50,
            created_at INTEGER NOT NULL
        )
    `);

    await db.execute(`
        CREATE TABLE IF NOT EXISTS certificates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            template_id INTEGER,
            recipient_name TEXT NOT NULL,
            image_url TEXT NOT NULL,
            delivered_via TEXT,
            created_at INTEGER NOT NULL
        )
    `);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_certificates_event ON certificates (event_id)`);
    // Public verification code printed on every certificate (BM-XXXXXXXX). Old rows get one too.
    try { await db.execute(`ALTER TABLE certificates ADD COLUMN code TEXT`); } catch (e) {}
    // Template text style: size as % of the image height (NULL = the old fixed-size style) and colour.
    try { await db.execute(`ALTER TABLE certificate_templates ADD COLUMN name_size_pct REAL`); } catch (e) {}
    try { await db.execute(`ALTER TABLE certificate_templates ADD COLUMN name_color TEXT`); } catch (e) {}
    // Designs uploaded by event organizers: which font, which event, who made it, and whether the organizer
    // has sent it to the admin ('draft' = still editing, 'submitted' = ready for the admin to send).
    try { await db.execute(`ALTER TABLE certificate_templates ADD COLUMN font TEXT`); } catch (e) {}
    try { await db.execute(`ALTER TABLE certificate_templates ADD COLUMN event_id INTEGER`); } catch (e) {}
    try { await db.execute(`ALTER TABLE certificate_templates ADD COLUMN created_by INTEGER`); } catch (e) {}
    try { await db.execute(`ALTER TABLE certificate_templates ADD COLUMN status TEXT`); } catch (e) {}
    try { await db.execute(`ALTER TABLE certificate_templates ADD COLUMN updated_at INTEGER`); } catch (e) {}
    try { await db.execute(`CREATE INDEX IF NOT EXISTS idx_cert_templates_event ON certificate_templates (event_id)`); } catch (e) {}
    await db.execute(`CREATE UNIQUE INDEX IF NOT EXISTS idx_certificates_code ON certificates (code)`);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_certificates_user ON certificates (user_id)`);
    try {
        const missingCodes = await db.execute(`SELECT id FROM certificates WHERE code IS NULL`);
        for (const row of missingCodes.rows) {
            await db.execute({ sql: 'UPDATE certificates SET code = ? WHERE id = ?', args: [await uniqueCertificateCode(), row.id] });
        }
    } catch (e) { console.error('certificate code backfill failed:', e.message); }

    // In-app notification bell — separate from Telegram notifications, since
    // most users don't have that linked. This is what powers the bell icon
    // and its unread red dot in the navbar.
    await db.execute(`
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            type TEXT NOT NULL,
            content TEXT NOT NULL,
            link TEXT,
            is_read INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        )
    `);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications (user_id, created_at)`);

    // Web Push subscriptions — real OS/browser-level notifications (the "top
    // shade on mobile" behavior), one row per device/browser a user enabled
    // notifications on.
    await db.execute(`
        CREATE TABLE IF NOT EXISTS push_subscriptions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            endpoint TEXT NOT NULL UNIQUE,
            p256dh TEXT NOT NULL,
            auth TEXT NOT NULL,
            created_at INTEGER NOT NULL
        )
    `);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_push_user ON push_subscriptions (user_id)`);


    // Profile enrichment: photo, birthdate (age is calculated from this, not stored directly), region
    try { await db.execute(`ALTER TABLE users ADD COLUMN photo_url TEXT`); } catch (e) {}
    try { await db.execute(`ALTER TABLE users ADD COLUMN birthdate TEXT`); } catch (e) {}
    try { await db.execute(`ALTER TABLE users ADD COLUMN region TEXT`); } catch (e) {}

    // Moderation: block/unblock via Telegram bot admin command
    try { await db.execute(`ALTER TABLE users ADD COLUMN is_blocked INTEGER DEFAULT 0`); } catch (e) {}

    // Language preference (uz / qq / ru / en) — set from the nav language
    // switcher (see /api/lang below); lets a logged-in user's choice follow
    // them to a new device instead of being stuck to one browser's cookie.
    try { await db.execute(`ALTER TABLE users ADD COLUMN lang TEXT DEFAULT 'uz'`); } catch (e) {}

    // Two-way support chat: tracks every message in either direction so an
    // admin reply (via Telegram's native Reply feature) can be routed back
    // to the correct user, whether they reached out via Telegram or the website.
    await db.execute(`
        CREATE TABLE IF NOT EXISTS support_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            telegram_chat_id TEXT NOT NULL,
            website_username TEXT,
            direction TEXT NOT NULL,
            content TEXT,
            admin_message_id TEXT,
            created_at INTEGER NOT NULL
        )
    `);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_support_admin_msg ON support_messages (admin_message_id)`);
    await db.execute(`
        CREATE TABLE IF NOT EXISTS support_admin_copies (
            admin_chat_id TEXT NOT NULL,
            admin_message_id TEXT NOT NULL,
            telegram_chat_id TEXT NOT NULL,
            website_username TEXT
        )
    `);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_support_admin_copy ON support_admin_copies (admin_chat_id, admin_message_id)`);

    // BirMillaters — the volunteers / regional coordinators shown on /birmillaters.
    // Each one is a real site account (username), so "BirMillat'da yozing" can open
    // a direct chat. Everything here is managed from the admin Telegram bot (/bm).
    await db.execute(`
        CREATE TABLE IF NOT EXISTS birmillaters (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            display_name TEXT,
            title TEXT,
            region TEXT,
            about TEXT,
            my_way TEXT,
            instagram TEXT,
            linkedin TEXT,
            telegram TEXT,
            photo_url TEXT,
            sort_order INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at INTEGER NOT NULL
        )
    `);

    // SEO additions: a permanent name-based URL (slug), an optional
    // "achievements" text, and a last-modified time (kept up to date by a trigger).
    for (const col of ['slug TEXT', 'achievements TEXT', 'updated_at INTEGER']) {
        try { await db.execute(`ALTER TABLE birmillaters ADD COLUMN ${col}`); } catch (e) { /* already there */ }
    }
    await db.execute(`CREATE UNIQUE INDEX IF NOT EXISTS idx_birmillaters_slug ON birmillaters (slug)`);

    // Anonymous 1-5 star ratings of BirMillaters. There is deliberately NO user id here:
    // rater_key is an HMAC(secret, userId:birmillaterId), enough to stop double voting and to
    // let a person change their own vote, but useless for finding out who voted. No timestamps either.
    await db.execute(`
        CREATE TABLE IF NOT EXISTS birmillater_ratings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            birmillater_id INTEGER NOT NULL,
            rater_key TEXT NOT NULL,
            stars INTEGER NOT NULL CHECK (stars BETWEEN 1 AND 5),
            UNIQUE (birmillater_id, rater_key)
        )
    `);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_bm_ratings_target ON birmillater_ratings (birmillater_id)`);
    try {
        await db.execute(`
            CREATE TRIGGER IF NOT EXISTS trg_birmillaters_updated
            AFTER UPDATE OF display_name, title, region, about, my_way, achievements, instagram, linkedin, telegram, photo_url, is_active ON birmillaters
            BEGIN
                UPDATE birmillaters SET updated_at = CAST(strftime('%s', 'now') AS INTEGER) * 1000 WHERE id = NEW.id;
            END
        `);
    } catch (e) { console.error('birmillaters updated_at trigger not created:', e.message); }
    try { await backfillBirmillaterSlugs(); } catch (e) { console.error('backfillBirmillaterSlugs failed:', e); }
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_support_chat ON support_messages (telegram_chat_id)`);

    // Profile achievements/certificates — title + image always shown, description/date optional and revealed on click
    await db.execute(`
        CREATE TABLE IF NOT EXISTS achievements (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            image_url TEXT NOT NULL,
            description TEXT,
            achieved_date TEXT,
            created_at INTEGER NOT NULL
        )
    `);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_achievements_user ON achievements (user_id)`);

    // Follows — Instagram-style "follow request" model, not a mutual/instant
    // follow: a row starts 'pending' when A requests to follow B, and only
    // becomes 'accepted' once B approves it. B doesn't automatically follow
    // A back. Declining or unfollowing just deletes the row (no need to keep
    // a rejected-request history around).
    await db.execute(`
        CREATE TABLE IF NOT EXISTS follows (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            requester_id INTEGER NOT NULL,
            target_id INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at INTEGER NOT NULL,
            responded_at INTEGER,
            UNIQUE(requester_id, target_id)
        )
    `);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_follows_target ON follows (target_id, status)`);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_follows_requester ON follows (requester_id, status)`);

    // Founders and core team members are public records managed only by the
    // account named in FOUNDER_ADMIN_USERNAME (configured in the host).
    await db.execute(`
        CREATE TABLE IF NOT EXISTS founders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            position TEXT NOT NULL,
            description TEXT NOT NULL,
            photo_url TEXT NOT NULL,
            sort_order INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        )
    `);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_founders_sort ON founders (sort_order, created_at)`);
    // Social links shown as icon+label buttons on the "Ijtimoiy tarmoq" page —
    // all optional, all managed by the same founder-admin account.
    try { await db.execute(`ALTER TABLE founders ADD COLUMN instagram_url TEXT`); } catch (e) {}
    try { await db.execute(`ALTER TABLE founders ADD COLUMN telegram_url TEXT`); } catch (e) {}
    try { await db.execute(`ALTER TABLE founders ADD COLUMN linkedin_url TEXT`); } catch (e) {}

    // Communities — open group chats, anyone can create/join, creator can remove members
    await db.execute(`
        CREATE TABLE IF NOT EXISTS communities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT,
            category TEXT,
            creator_id INTEGER NOT NULL,
            created_at INTEGER NOT NULL
        )
    `);
    try { await db.execute(`ALTER TABLE communities ADD COLUMN image_url TEXT`); } catch (e) {}

    await db.execute(`
        CREATE TABLE IF NOT EXISTS community_members (
            community_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            joined_at INTEGER NOT NULL,
            role TEXT NOT NULL DEFAULT 'member',
            PRIMARY KEY (community_id, user_id)
        )
    `);
    try { await db.execute(`ALTER TABLE community_members ADD COLUMN role TEXT NOT NULL DEFAULT 'member'`); } catch (e) {}

    await db.execute(`
        CREATE TABLE IF NOT EXISTS community_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            community_id INTEGER NOT NULL,
            sender_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            reply_to_id INTEGER
        )
    `);
    try { await db.execute(`ALTER TABLE community_messages ADD COLUMN reply_to_id INTEGER`); } catch (e) {}
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_community_messages ON community_messages (community_id, created_at)`);
    // Last community message each member has seen, so the Messages inbox can show unread badges.
    await db.execute(`
        CREATE TABLE IF NOT EXISTS community_reads (
            community_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            last_read_id INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (community_id, user_id)
        )
    `);

    // Email verification codes (used at registration and for password reset)
    await db.execute(`
        CREATE TABLE IF NOT EXISTS verification_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            code TEXT NOT NULL,
            purpose TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            used INTEGER DEFAULT 0,
            created_at INTEGER NOT NULL
        )
    `);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_verification_email ON verification_codes (email, purpose)`);
    // Brute-force protection: wrong guesses so far, and (phone signups) which Telegram chat claimed the code.
    try { await db.execute(`ALTER TABLE verification_codes ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0`); } catch (e) {}
    try { await db.execute(`ALTER TABLE verification_codes ADD COLUMN claimed_chat_id TEXT`); } catch (e) {}

    // Pending registrations: holds username/password while a verification code
    // is outstanding. The real `users` row is only created once the code is
    // confirmed — this is what stops half-finished signups from permanently
    // occupying a username/email/phone if the person never completes it.
    // The `email` column doubles as a generic identifier: for phone signups it
    // holds the phone number instead — `method` says which one it actually is.
    await db.execute(`
        CREATE TABLE IF NOT EXISTS pending_registrations (
            email TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            method TEXT NOT NULL DEFAULT 'email',
            created_at INTEGER NOT NULL
        )
    `);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_pending_username ON pending_registrations (username)`);
    try { await db.execute(`ALTER TABLE pending_registrations ADD COLUMN method TEXT NOT NULL DEFAULT 'email'`); } catch (e) {}

    // "Telegram orqali kirish": one row per login attempt started on the website (see the Telegram login section).
    await db.execute(`
        CREATE TABLE IF NOT EXISTS telegram_login_requests (
            id TEXT PRIMARY KEY,
            token_hash TEXT NOT NULL UNIQUE,
            code INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            chat_id TEXT,
            user_id INTEGER,
            device TEXT,
            next_path TEXT,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
        )
    `);

    // Self-service account deletion: one row per person who started it. scheduled_for stays NULL until they confirm the code.
    await db.execute(`
        CREATE TABLE IF NOT EXISTS account_deletions (
            user_id INTEGER PRIMARY KEY,
            channel TEXT,
            code_hash TEXT,
            code_expires_at INTEGER,
            attempts INTEGER NOT NULL DEFAULT 0,
            requested_at INTEGER NOT NULL,
            scheduled_for INTEGER,
            cancel_token TEXT
        )
    `);

    // Community events — submitted by users, require approval before going public
    await db.execute(`
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            creator_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            description TEXT,
            category TEXT,
            mode TEXT NOT NULL DEFAULT 'in_person',
            location TEXT,
            event_date INTEGER NOT NULL,
            capacity INTEGER,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at INTEGER NOT NULL
        )
    `);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_events_status ON events (status, event_date)`);
    try { await db.execute(`ALTER TABLE events ADD COLUMN social_link TEXT`); } catch (e) {}
    try { await db.execute(`ALTER TABLE events ADD COLUMN map_link TEXT`); } catch (e) {}
    try { await db.execute(`ALTER TABLE events ADD COLUMN plan_link TEXT`); } catch (e) {}
    // "Yaqinda bo'lib o'tgan tadbirlar" — after an event's date has passed, its
    // creator can add a recap photo + short note, shown on the past-events tab.
    try { await db.execute(`ALTER TABLE events ADD COLUMN recap_image_url TEXT`); } catch (e) {}
    try { await db.execute(`ALTER TABLE events ADD COLUMN recap_note TEXT`); } catch (e) {}
    // Optional organizer-defined registration questions (Google-Forms-style
    // short answers, e.g. "To'liq ism sharifingiz", "Maktabingiz") — a JSON
    // array of {id, label, required}. Answers are stored per-attendee below.
    try { await db.execute(`ALTER TABLE events ADD COLUMN registration_questions TEXT`); } catch (e) {}

    await db.execute(`
        CREATE TABLE IF NOT EXISTS event_attendees (
            event_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            joined_at INTEGER NOT NULL,
            answers TEXT,
            PRIMARY KEY (event_id, user_id)
        )
    `);
    try { await db.execute(`ALTER TABLE event_attendees ADD COLUMN answers TEXT`); } catch (e) {}

    // ---------- Event organizing team, team gallery, participant feedback, QR check-in ----------
    // A coordinator is another user the event's creator has vouched for, with a
    // free-text role label the creator chooses themselves (e.g. "Moderator",
    // "Fotosurat"). Coordinators get the same event-management rights as the
    // creator (posting team updates, scanning check-in QR codes).
    await db.execute(`
        CREATE TABLE IF NOT EXISTS event_coordinators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            role_label TEXT NOT NULL,
            added_by INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            UNIQUE(event_id, user_id)
        )
    `);

    // The organizing team's own gallery/writeup for a past event — this is the
    // primary, featured content on the "Tashkil qilingan tadbirlar" tab.
    await db.execute(`
        CREATE TABLE IF NOT EXISTS event_team_posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER NOT NULL,
            author_id INTEGER NOT NULL,
            image_url TEXT,
            caption TEXT,
            created_at INTEGER NOT NULL
        )
    `);
    // Instagram-style multi-photo posts — image_url (singular) is kept only so
    // older rows created before this still have a cover image; every post
    // created from now on stores its full photo set here instead.
    try { await db.execute(`ALTER TABLE event_team_posts ADD COLUMN image_urls TEXT`); } catch (e) {}
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_team_posts_event ON event_team_posts (event_id, created_at)`);

    // Participant feedback on a past event — deliberately lighter-weight than
    // the team's posts (no star rating, just a note + optional photo), shown
    // secondary to the organizing team's content.
    await db.execute(`
        CREATE TABLE IF NOT EXISTS event_reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            text TEXT,
            image_url TEXT,
            created_at INTEGER NOT NULL,
            UNIQUE(event_id, user_id)
        )
    `);

    // QR check-in passes. Created only after a participant confirms attendance
    // AND passes the Turnstile challenge (so a single click can't be spammed
    // into generating throwaway passes). The token is what's embedded in the
    // QR code; /checkin/:token is what an organizer's camera opens when they
    // scan it at the door.
    await db.execute(`
        CREATE TABLE IF NOT EXISTS event_checkins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            token TEXT UNIQUE NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            checked_in_at INTEGER,
            checked_in_by INTEGER,
            created_at INTEGER NOT NULL,
            UNIQUE(event_id, user_id)
        )
    `);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_checkins_token ON event_checkins (token)`);

    // Which channel a registrant wants their post-event certificate delivered
    // through. Set by the attendee themselves on the event page, used only
    // for people who actually checked in (see getCheckedInAttendees) — someone
    // who registered but never showed up never gets a certificate at all,
    // regardless of this preference.
    try { await db.execute(`ALTER TABLE event_attendees ADD COLUMN certificate_delivery TEXT`); } catch (e) {}
    // The full name a person typed when registering: this is what gets printed on their certificate.
    try { await db.execute(`ALTER TABLE event_attendees ADD COLUMN full_name TEXT`); } catch (e) {}

    // ---------- Volunteer opportunities board ----------
    // Deliberately lighter-weight than events: no admin approval, posted and
    // live immediately — closer to a job-board listing than a public event.
    await db.execute(`
        CREATE TABLE IF NOT EXISTS volunteer_opportunities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            creator_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            mode TEXT NOT NULL DEFAULT 'offline',
            city TEXT,
            social_link TEXT,
            status TEXT NOT NULL DEFAULT 'active',
            created_at INTEGER NOT NULL
        )
    `);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_volunteer_status ON volunteer_opportunities (status, created_at)`);

    // Admin-only announcements shown at the top of the home page, managed
    // entirely through the Telegram admin bot (no web UI for creating these —
    // by design, only the founder's own Telegram chat can post one).
    await db.execute(`
        CREATE TABLE IF NOT EXISTS home_posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            content TEXT NOT NULL,
            image_url TEXT,
            created_at INTEGER NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1
        )
    `);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_home_posts_active ON home_posts (is_active, created_at)`);

    // A "hand raise" — someone expressing interest, with an optional short
    // note. One per person per opportunity.
    await db.execute(`
        CREATE TABLE IF NOT EXISTS volunteer_responses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            opportunity_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            message TEXT,
            created_at INTEGER NOT NULL,
            UNIQUE(opportunity_id, user_id)
        )
    `);

    // Simple session store table (replaces connect-sqlite3, which wrote to local disk)
    await db.execute(`
        CREATE TABLE IF NOT EXISTS sessions (
            sid TEXT PRIMARY KEY,
            sess TEXT NOT NULL,
            expires INTEGER NOT NULL
        )
    `);
    // user_id lets us sign someone out of every device (password reset, block, account deletion).
    try { await db.execute(`ALTER TABLE sessions ADD COLUMN user_id INTEGER`); } catch (e) {}
    try { await db.execute(`CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id)`); } catch (e) {}
    try { await db.execute(`CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions (expires)`); } catch (e) {}

    // Direct messages between two users
    await db.execute(`
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER NOT NULL,
            receiver_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            is_read INTEGER DEFAULT 0
        )
    `);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages (sender_id, receiver_id)`);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_messages_pair2 ON messages (receiver_id, sender_id)`);
    try { await db.execute(`ALTER TABLE messages ADD COLUMN is_deleted INTEGER DEFAULT 0`); } catch (e) {}
    // Which earlier message this one replies to (NULL = a normal message)
    try { await db.execute(`ALTER TABLE messages ADD COLUMN reply_to_id INTEGER`); } catch (e) {}
    try { await db.execute(`ALTER TABLE community_messages ADD COLUMN is_deleted INTEGER DEFAULT 0`); } catch (e) {}

    // Moderation: counts how many articles this user has had removed for
    // violating rules. Reaching 3 auto-bans the account (reuses setUserBlocked,
    // same mechanism as the existing Telegram /block command).
    try { await db.execute(`ALTER TABLE users ADD COLUMN warning_count INTEGER DEFAULT 0`); } catch (e) {}
    // Public, shareable BM ID ("#BM" + 10 digits), unique per account. Existing accounts get one on startup.
    try { await db.execute(`ALTER TABLE users ADD COLUMN bm_id TEXT`); } catch (e) {}
    await db.execute(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_bm_id ON users (bm_id)`);
    await backfillBmIds();

    // Articles ("Maqolalar") — publish immediately, no pre-review. Quality is
    // enforced after the fact via reports: anyone can report an article, you
    // review the report on Telegram, and can delete it with one command,
    // which automatically issues a warning to the author.
    await db.execute(`
        CREATE TABLE IF NOT EXISTS articles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            author_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            created_at INTEGER NOT NULL
        )
    `);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_articles_created ON articles (created_at)`);
    await db.execute(`CREATE INDEX IF NOT EXISTS idx_articles_author ON articles (author_id)`);

    await db.execute(`
        CREATE TABLE IF NOT EXISTS article_likes (
            article_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            PRIMARY KEY (article_id, user_id)
        )
    `);

    // One report per user per article — prevents someone spamming reports to
    // pressure a takedown; you still see every distinct reporter's reason.
    await db.execute(`
        CREATE TABLE IF NOT EXISTS article_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            article_id INTEGER NOT NULL,
            reporter_id INTEGER NOT NULL,
            reason TEXT,
            created_at INTEGER NOT NULL,
            UNIQUE(article_id, reporter_id)
        )
    `);
}

// ---------- Data access helpers (all async now) ----------
async function getUser(username) {
    const result = await db.execute({
        sql: 'SELECT * FROM users WHERE username = ?',
        args: [username]
    });
    return result.rows[0] || null;
}

// "Dilfuza" and "dilfuza" are the same identity as far as uniqueness and
// login are concerned — only the casing the person originally registered
// with is kept for display.
async function getUserCaseInsensitive(username) {
    const result = await db.execute({
        sql: 'SELECT * FROM users WHERE username = ? COLLATE NOCASE',
        args: [username]
    });
    return result.rows[0] || null;
}

async function getUserByEmail(email) {
    const result = await db.execute({
        sql: 'SELECT * FROM users WHERE email = ?',
        args: [email]
    });
    return result.rows[0] || null;
}

async function getUserByPhone(phone) {
    const result = await db.execute({
        sql: 'SELECT * FROM users WHERE phone = ?',
        args: [phone]
    });
    return result.rows[0] || null;
}

async function getUserById(id) {
    const result = await db.execute({
        sql: 'SELECT * FROM users WHERE id = ?',
        args: [id]
    });
    return result.rows[0] || null;
}

// Site-wide announcement — new article, new event, an admin update. Sent to
// every subscribed device on the site (optionally skipping one user, e.g.
// an article's own author). Same never-throws contract as sendPushToUser.
async function broadcastPush({ title, body, link }, excludeUserId) {
    if (!PUSH_ENABLED) return;
    try {
        const sql = excludeUserId
            ? 'SELECT * FROM push_subscriptions WHERE user_id != ?'
            : 'SELECT * FROM push_subscriptions';
        const result = await db.execute(excludeUserId ? { sql, args: [excludeUserId] } : { sql });
        const payload = JSON.stringify({ title, body, link: link || '/home' });
        for (const row of result.rows) {
            const subscription = { endpoint: row.endpoint, keys: { p256dh: row.p256dh, auth: row.auth } };
            try {
                await webpush.sendNotification(subscription, payload);
            } catch (err) {
                if (err.statusCode === 404 || err.statusCode === 410) {
                    await deletePushSubscriptionByEndpoint(row.endpoint);
                } else {
                    console.error('Broadcast push send failed (non-fatal):', err.message);
                }
            }
        }
    } catch (err) {
        console.error('broadcastPush failed (non-fatal):', err);
    }
}

// The Telegram equivalent, deliberately reserved for less frequent, bigger
// news (new approved events) rather than every article — Telegram is a much
// more "interruptive" channel than a browser notification, so this is meant
// to stay rare. Sent only to accounts that have linked Telegram.
async function broadcastTelegram(text, excludeUserId) {
    try {
        const sql = excludeUserId
            ? 'SELECT telegram_chat_id FROM users WHERE telegram_chat_id IS NOT NULL AND id != ?'
            : 'SELECT telegram_chat_id FROM users WHERE telegram_chat_id IS NOT NULL';
        const result = await db.execute(excludeUserId ? { sql, args: [excludeUserId] } : { sql });
        for (const row of result.rows) {
            try {
                await sendTelegramMessageTo(row.telegram_chat_id, text);
            } catch (err) {
                console.error('Broadcast telegram send failed (non-fatal):', err.message);
            }
        }
    } catch (err) {
        console.error('broadcastTelegram failed (non-fatal):', err);
    }
}

async function getUserByTelegramChatId(chatId) {
    const result = await db.execute({
        sql: 'SELECT * FROM users WHERE telegram_chat_id = ?',
        args: [String(chatId)]
    });
    return result.rows[0] || null;
}

// ---------- BM ID: "#BM" + 10 random digits, unique per account ----------
function randomBmId() {
    let digits = '';
    for (let i = 0; i < 10; i++) digits += crypto.randomInt(0, 10);   // crypto-grade randomness, not guessable
    return '#BM' + digits;
}
async function generateUniqueBmId() {
    for (let i = 0; i < 25; i++) {
        const candidate = randomBmId();
        const taken = await db.execute({ sql: 'SELECT 1 FROM users WHERE bm_id = ?', args: [candidate] });
        if (taken.rows.length === 0) return candidate;
    }
    throw new Error('Could not generate a unique BM ID');
}
// Gives every account that has no ID one. Safe to run on every start.
async function backfillBmIds() {
    const missing = await db.execute(`SELECT id FROM users WHERE bm_id IS NULL OR bm_id = ''`);
    for (const row of missing.rows) {
        for (let attempt = 0; attempt < 5; attempt++) {
            try {
                await db.execute({
                    sql: `UPDATE users SET bm_id = ? WHERE id = ? AND (bm_id IS NULL OR bm_id = '')`,
                    args: [await generateUniqueBmId(), row.id]
                });
                break;
            } catch (e) { /* unique-index collision: try another number */ }
        }
    }
    if (missing.rows.length) console.log(`BM IDs assigned to ${missing.rows.length} existing account(s)`);
}
// Safety net for any account that somehow still has no ID when it is viewed
async function ensureBmId(user) {
    if (user.bm_id) return user.bm_id;
    await backfillBmIds();
    const fresh = await getUserById(user.id);
    return fresh ? fresh.bm_id : null;
}
// Search: "#BM4821", "bm 4821" or 4+ bare digits → the digits to look for; anything else → null
function parseBmIdQuery(q) {
    const s = String(q || '').trim().replace(/[\s-]/g, '');
    const m = s.match(/^#?(bm)?(\d{1,10})$/i);
    if (!m) return null;
    if (!m[1] && m[2].length < 4) return null;   // short bare numbers are probably a name/interest search
    return m[2];
}

async function createUser(username, email, phone, passwordHash, isVerified = 0) {
    const bmId = await generateUniqueBmId();
    const result = await db.execute({
        sql: 'INSERT INTO users (username, email, phone, password, name, is_verified, bm_id) VALUES (?, ?, ?, ?, ?, ?, ?)',
        args: [username, email || null, phone || null, passwordHash, username, isVerified, bmId]
    });
    return Number(result.lastInsertRowid);
}

// Wraps createUser to survive a duplicate-submission race: if two verify
// requests for the same pending registration land close together (e.g. a
// double-tap on a slow connection), both can pass the pre-check and one will
// hit a UNIQUE constraint violation on insert. Rather than surfacing that as
// "Server xatosi" to someone whose account was actually just created a moment
// earlier by their own other request, we detect that case and log them into
// the account that already exists instead of failing.
async function createUserSafely(username, email, phone, passwordHash) {
    try {
        return await createUser(username, email, phone, passwordHash, 1);
    } catch (err) {
        const existing = email ? await getUserByEmail(email) : (phone ? await getUserByPhone(phone) : await getUser(username));
        if (existing) {
            console.warn('createUserSafely: insert conflict, reusing existing account (likely a double-submit race):', username, email, phone);
            return existing.id;
        }
        throw err; // genuinely something else went wrong
    }
}

async function markUserVerified(email) {
    return db.execute({
        sql: 'UPDATE users SET is_verified = 1 WHERE email = ?',
        args: [email]
    });
}

async function markUserVerifiedByIdentifier(method, identifier) {
    const column = method === 'phone' ? 'phone' : 'email';
    return db.execute({
        sql: `UPDATE users SET is_verified = 1 WHERE ${column} = ?`,
        args: [identifier]
    });
}

async function updateUserPassword(email, passwordHash) {
    return db.execute({
        sql: 'UPDATE users SET password = ? WHERE email = ?',
        args: [passwordHash, email]
    });
}

// Generic version of updateUserPassword for the phone/Telegram reset flow,
// where the identifier lives in the `phone` column instead of `email`.
async function updateUserPasswordByIdentifier(method, identifier, passwordHash) {
    const column = method === 'phone' ? 'phone' : 'email';
    return db.execute({
        sql: `UPDATE users SET password = ? WHERE ${column} = ?`,
        args: [passwordHash, identifier]
    });
}

function generateSixDigitCode() {
    return String(crypto.randomInt(100000, 1000000));   // crypto-grade, Math.random is predictable
}

// How often a code may be sent to the same address: max 5 per hour and not twice within 30 seconds.
// Counted in the database so it still holds after a restart.
async function codeSendAllowed(identifier, purpose) {
    const now = Date.now();
    const r = await db.execute({
        sql: 'SELECT COUNT(*) AS n, MAX(created_at) AS last FROM verification_codes WHERE email = ? AND purpose = ? AND created_at > ?',
        args: [identifier, purpose, now - 60 * 60 * 1000]
    });
    const row = r.rows[0] || {};
    if (Number(row.n || 0) >= 5) return false;
    if (row.last && now - Number(row.last) < 30 * 1000) return false;
    return true;
}

async function createVerificationCode(email, purpose) {
    const code = generateSixDigitCode();
    const now = Date.now();
    const expiresAt = now + 15 * 60 * 1000; // 15 minutes
    // Only the newest code is ever valid. Before this, every request added another
    // valid code, which made guessing a code far easier.
    await db.execute({
        sql: 'UPDATE verification_codes SET used = 1 WHERE email = ? AND purpose = ? AND used = 0',
        args: [email, purpose]
    });
    await db.execute({
        sql: `INSERT INTO verification_codes (email, code, purpose, expires_at, used, created_at)
              VALUES (?, ?, ?, ?, 0, ?)`,
        args: [email, code, purpose, expiresAt, now]
    });
    return code;
}

const MAX_CODE_ATTEMPTS = 5;
async function verifyCode(email, code, purpose) {
    const result = await db.execute({
        sql: `SELECT * FROM verification_codes
              WHERE email = ? AND purpose = ? AND used = 0
              ORDER BY created_at DESC, id DESC LIMIT 1`,
        args: [email, purpose]
    });
    const row = result.rows[0];
    if (!row) return { valid: false, reason: 'Kod noto‘g‘ri' };
    if (row.expires_at < Date.now()) return { valid: false, reason: 'Kod muddati tugagan' };
    if (Number(row.attempts || 0) >= MAX_CODE_ATTEMPTS) {
        return { valid: false, reason: 'Juda ko‘p noto‘g‘ri urinish. Yangi kod so‘rang.' };
    }
    if (!safeEqual(String(code || '').trim(), row.code)) {
        await db.execute({ sql: 'UPDATE verification_codes SET attempts = attempts + 1 WHERE id = ?', args: [row.id] });
        return { valid: false, reason: 'Kod noto‘g‘ri' };
    }
    // "used = 0" in the WHERE makes this atomic: if two requests race, only one wins.
    const upd = await db.execute({ sql: 'UPDATE verification_codes SET used = 1 WHERE id = ? AND used = 0', args: [row.id] });
    if (!upd.rowsAffected) return { valid: false, reason: 'Kod noto‘g‘ri' };
    return { valid: true };
}

// ---------- Pending registration helpers ----------
// A pending registration reserves a username/email + hashed password while a
// verification code is outstanding. It expires after 30 minutes: past that, it
// no longer blocks the username/email from being used by someone else, and a
// stale code tied to it simply won't verify (verifyCode already checks expiry
// on the code itself too).
const PENDING_REGISTRATION_TTL_MS = 30 * 60 * 1000;

async function createPendingRegistration(identifier, username, passwordHash, method = 'email') {
    const now = Date.now();
    await db.execute({
        sql: `INSERT INTO pending_registrations (email, username, password_hash, method, created_at)
              VALUES (?, ?, ?, ?, ?)
              ON CONFLICT(email) DO UPDATE SET username = excluded.username, password_hash = excluded.password_hash, method = excluded.method, created_at = excluded.created_at`,
        args: [identifier, username, passwordHash, method, now]
    });
}

async function getPendingRegistration(identifier) {
    const result = await db.execute({ sql: 'SELECT * FROM pending_registrations WHERE email = ?', args: [identifier] });
    const row = result.rows[0];
    if (!row) return null;
    if (Date.now() - row.created_at > PENDING_REGISTRATION_TTL_MS) return null; // treat as expired
    return row;
}

async function deletePendingRegistration(identifier) {
    return db.execute({ sql: 'DELETE FROM pending_registrations WHERE email = ?', args: [identifier] });
}

// Username is considered taken if a real account has it, OR if someone else has
// a *fresh* (non-expired) pending registration holding it.
async function isUsernameTaken(username, excludeIdentifier = null) {
    const existing = await getUserCaseInsensitive(username);
    if (existing) return true;

    const result = await db.execute({
        sql: 'SELECT email, created_at FROM pending_registrations WHERE username = ? COLLATE NOCASE',
        args: [username]
    });
    for (const row of result.rows) {
        if (excludeIdentifier && row.email === excludeIdentifier) continue; // a person re-submitting their own pending signup is fine
        if (Date.now() - row.created_at <= PENDING_REGISTRATION_TTL_MS) return true;
    }
    return false;
}

// Looks up an active (unused, unexpired) verification code with no known
// identifier — used for the phone/Telegram-bot flow, where the person pastes
// their code directly into a Telegram chat and we only have the code itself,
// not which phone number it belongs to.
async function findActiveCodeByCodeOnly(code, purpose) {
    const result = await db.execute({
        sql: `SELECT * FROM verification_codes WHERE code = ? AND purpose = ? AND used = 0 ORDER BY created_at DESC LIMIT 1`,
        args: [code, purpose]
    });
    const row = result.rows[0];
    if (!row) return null;
    if (row.expires_at < Date.now()) return null;
    return row;
}

async function updateUserProfile(username, { name, bio, interests, birthdate, region, showcasePublic }) {
    return db.execute({
        sql: `UPDATE users SET name = ?, bio = ?, interests = ?, birthdate = ?, region = ?, showcase_public = ? WHERE username = ?`,
        args: [name, bio, JSON.stringify(interests), birthdate || null, region || null, showcasePublic ? 1 : 0, username]
    });
}

async function updateUserPhoto(userId, photoUrl) {
    return db.execute({
        sql: 'UPDATE users SET photo_url = ? WHERE id = ?',
        args: [photoUrl, userId]
    });
}

// Signs a user out everywhere. Optionally keeps one session (e.g. the one that just changed the password).
async function destroyUserSessions(userId, exceptSid) {
    try {
        if (exceptSid) await db.execute({ sql: 'DELETE FROM sessions WHERE user_id = ? AND sid != ?', args: [userId, exceptSid] });
        else await db.execute({ sql: 'DELETE FROM sessions WHERE user_id = ?', args: [userId] });
        // Sessions saved before the user_id column existed: find them by looking inside the JSON.
        const legacy = await db.execute('SELECT sid, sess FROM sessions WHERE user_id IS NULL');
        for (const row of legacy.rows) {
            try {
                if (JSON.parse(row.sess).userId === userId && row.sid !== exceptSid) {
                    await db.execute({ sql: 'DELETE FROM sessions WHERE sid = ?', args: [row.sid] });
                }
            } catch (e) { /* skip malformed session rows */ }
        }
    } catch (err) {
        console.error('destroyUserSessions failed (non-fatal):', err.message);
    }
}

// Housekeeping: expired sessions, old codes and abandoned signups were never cleaned up before.
async function runMaintenance() {
    const now = Date.now();
    try {
        await db.execute({ sql: 'DELETE FROM sessions WHERE expires < ?', args: [now] });
        await db.execute({ sql: 'DELETE FROM verification_codes WHERE created_at < ?', args: [now - 24 * 60 * 60 * 1000] });
        await db.execute({ sql: 'DELETE FROM pending_registrations WHERE created_at < ?', args: [now - 24 * 60 * 60 * 1000] });
    } catch (err) {
        console.error('Maintenance job failed (non-fatal):', err.message);
    }
    await processScheduledDeletions();
}
function startMaintenanceJobs() {
    runMaintenance();
    setInterval(runMaintenance, 60 * 60 * 1000).unref();
}

async function setUserBlocked(username, blocked) {
    const result = await db.execute({
        sql: 'UPDATE users SET is_blocked = ? WHERE username = ?',
        args: [blocked ? 1 : 0, username]
    });

    if (blocked && result.rowsAffected > 0) {
        // Destroy any active session(s) for this user so the block takes
        // effect immediately, not just the next time they try to log in.
        // Sessions store userId inside a JSON blob, so we scan rather than
        // query it directly — sessions tables are small enough that this is fine.
        const user = await getUser(username);
        if (user) {
            await destroyUserSessions(user.id);
            // An already-open chat connection outlives its destroyed session, so close it too.
            const open = typeof onlineUsers !== 'undefined' ? onlineUsers.get(user.id) : null;
            if (open) for (const sid of [...open]) { const sk = io.sockets.sockets.get(sid); if (sk) sk.disconnect(true); }
        }
    }

    return result.rowsAffected > 0;
}

// ---------- Telegram account linking & per-user notifications ----------
const TELEGRAM_LINK_TOKEN_TTL_MS = 15 * 60 * 1000;

function generateLinkToken() {
    return crypto.randomBytes(16).toString('hex');   // unguessable (Math.random was not)
}

// Creating a new token replaces any earlier one, so only the newest link ever works.
async function createTelegramLinkToken(userId) {
    const token = generateLinkToken();
    await db.execute({
        sql: 'UPDATE users SET telegram_link_token = ?, telegram_link_token_expires = ? WHERE id = ?',
        args: [token, Date.now() + TELEGRAM_LINK_TOKEN_TTL_MS, userId]
    });
    return token;
}

// Called when someone messages the bot with /start <token>. Links that Telegram chat to the
// website account that created the token. Rules:
//  - the token must exist and not be expired,
//  - one Telegram chat can belong to one profile only,
//  - if the profile was already linked to a different chat, the new chat REPLACES it
//    (this is how a person who switched Telegram accounts moves their profile over),
//    and the old chat is told.
// Returns { ok: true, user, replacedPrevious } or { ok: false, reason, otherUsername? }.
async function linkTelegramByToken(token, chatId) {
    const result = await db.execute({
        sql: 'SELECT id, username, telegram_chat_id, telegram_link_token_expires FROM users WHERE telegram_link_token = ?',
        args: [token]
    });
    const user = result.rows[0];
    if (!user) return { ok: false, reason: 'invalid' };
    if (!user.telegram_link_token_expires || Number(user.telegram_link_token_expires) < Date.now()) {
        await db.execute({ sql: 'UPDATE users SET telegram_link_token = NULL, telegram_link_token_expires = NULL WHERE id = ?', args: [user.id] });
        return { ok: false, reason: 'expired' };
    }

    const chat = String(chatId);
    const other = await db.execute({ sql: 'SELECT username FROM users WHERE telegram_chat_id = ? AND id != ? LIMIT 1', args: [chat, user.id] });
    if (other.rows[0]) return { ok: false, reason: 'chat_in_use', otherUsername: other.rows[0].username };

    const previous = user.telegram_chat_id ? String(user.telegram_chat_id) : null;
    await db.execute({
        sql: 'UPDATE users SET telegram_chat_id = ?, telegram_link_token = NULL, telegram_link_token_expires = NULL WHERE id = ?',
        args: [chat, user.id]
    });

    const replacedPrevious = !!(previous && previous !== chat);
    if (replacedPrevious) {
        sendTelegramMessageTo(previous,
            `🔁 <b>@${escapeHtmlForTelegram(user.username)}</b> hisobi boshqa Telegram akkauntga o'tkazildi. Endi bildirishnomalar bu yerga kelmaydi.\\n\\nAgar buni siz qilmagan bo'lsangiz, saytda parolingizni almashtiring va ${SITE_URL}/support orqali yozing.`
        ).catch(() => {});
    }
    return { ok: true, user: { id: user.id, username: user.username }, replacedPrevious };
}

// Disconnects whichever Telegram chat a profile is linked to. Returns the old chat id (or null).
async function unlinkTelegramForUser(userId) {
    const r = await db.execute({ sql: 'SELECT username, telegram_chat_id FROM users WHERE id = ?', args: [userId] });
    const row = r.rows[0];
    if (!row) return null;
    await db.execute({
        sql: 'UPDATE users SET telegram_chat_id = NULL, telegram_link_token = NULL, telegram_link_token_expires = NULL WHERE id = ?',
        args: [userId]
    });
    const oldChat = row.telegram_chat_id ? String(row.telegram_chat_id) : null;
    if (oldChat) {
        sendTelegramMessageTo(oldChat,
            `🔌 <b>@${escapeHtmlForTelegram(row.username)}</b> hisobi bu Telegramdan uzildi. Endi bildirishnomalar bu yerga kelmaydi.\\n\\nAgar buni siz qilmagan bo'lsangiz, saytda parolingizni almashtiring va ${SITE_URL}/support orqali yozing.`
        ).catch(() => {});
    }
    return oldChat;
}

// Fire-and-forget notification to a specific user's linked Telegram chat.
// Silently does nothing if they haven't linked an account — this must never
// throw and block the action that triggered it (a like/message/join should
// still succeed even if the notification fails).
async function notifyUserViaTelegram(userId, text) {
    try {
        const result = await db.execute({ sql: 'SELECT telegram_chat_id FROM users WHERE id = ?', args: [userId] });
        const chatId = result.rows[0] && result.rows[0].telegram_chat_id;
        if (!chatId) return;
        await sendTelegramMessageTo(chatId, text);
    } catch (err) {
        console.error('notifyUserViaTelegram failed (non-fatal):', err);
    }
}

// ---------- In-app notifications (bell icon) ----------
async function createNotification(userId, type, content, link) {
    await db.execute({
        sql: `INSERT INTO notifications (user_id, type, content, link, is_read, created_at) VALUES (?, ?, ?, ?, 0, ?)`,
        args: [userId, type, content, link || null, Date.now()]
    });
}

async function getUserNotifications(userId, limit = 30) {
    const result = await db.execute({
        sql: `SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT ?`,
        args: [userId, limit]
    });
    return result.rows;
}

async function getUnreadNotificationCount(userId) {
    const result = await db.execute({
        sql: `SELECT COUNT(*) as count FROM notifications WHERE user_id = ? AND is_read = 0`,
        args: [userId]
    });
    return result.rows[0].count;
}

async function markNotificationsRead(userId) {
    await db.execute({
        sql: `UPDATE notifications SET is_read = 1 WHERE user_id = ? AND is_read = 0`,
        args: [userId]
    });
}

// ---------- Web Push ----------
async function savePushSubscription(userId, subscription) {
    await db.execute({
        sql: `INSERT INTO push_subscriptions (user_id, endpoint, p256dh, auth, created_at) VALUES (?, ?, ?, ?, ?)
              ON CONFLICT(endpoint) DO UPDATE SET user_id = excluded.user_id, p256dh = excluded.p256dh, auth = excluded.auth`,
        args: [userId, subscription.endpoint, subscription.keys.p256dh, subscription.keys.auth, Date.now()]
    });
}

async function deletePushSubscriptionByEndpoint(endpoint) {
    await db.execute({ sql: `DELETE FROM push_subscriptions WHERE endpoint = ?`, args: [endpoint] });
}

// Sends a real push notification to every device this user has subscribed
// on. Never throws — a dead/expired subscription just gets cleaned up
// silently, and any failure here must never block the action that
// triggered it (a like/message/join should always succeed regardless).
async function sendPushToUser(userId, { title, body, link }) {
    if (!PUSH_ENABLED) return;
    try {
        const result = await db.execute({ sql: 'SELECT * FROM push_subscriptions WHERE user_id = ?', args: [userId] });
        const payload = JSON.stringify({ title, body, link: link || '/home' });
        for (const row of result.rows) {
            const subscription = { endpoint: row.endpoint, keys: { p256dh: row.p256dh, auth: row.auth } };
            try {
                await webpush.sendNotification(subscription, payload);
            } catch (err) {
                if (err.statusCode === 404 || err.statusCode === 410) {
                    // Subscription expired or the browser revoked it — clean it up.
                    await deletePushSubscriptionByEndpoint(row.endpoint);
                } else {
                    console.error('Push send failed (non-fatal):', err.message);
                }
            }
        }
    } catch (err) {
        console.error('sendPushToUser failed (non-fatal):', err);
    }
}

// Fires all three notification channels at once (in-app bell, push, Telegram)
// for a given user, wherever a notify-worthy action happens. `content` should
// be plain, unescaped text — HTML-escaping for Telegram's parse_mode happens
// here internally, so callers don't need to think about it.
function notifyUser(userId, { type, content, link, pushTitle }) {
    createNotification(userId, type, content, link).catch(e => console.error('createNotification failed:', e));
    sendPushToUser(userId, { title: pushTitle || 'BirMillat', body: content, link });
    notifyUserViaTelegram(userId, escapeHtmlForTelegram(content));
}

// ---------- Follows (Instagram-style follow requests) ----------
// A request is created 'pending' and only becomes a real follow once the
// target accepts it. See the `follows` table comment in initDb for why.
async function createFollowRequest(requesterId, targetId) {
    const now = Date.now();
    await db.execute({
        sql: `INSERT INTO follows (requester_id, target_id, status, created_at)
              VALUES (?, ?, 'pending', ?)
              ON CONFLICT(requester_id, target_id) DO NOTHING`,
        args: [requesterId, targetId, now]
    });
    const result = await db.execute({
        sql: 'SELECT * FROM follows WHERE requester_id = ? AND target_id = ?',
        args: [requesterId, targetId]
    });
    return result.rows[0] || null;
}

async function getFollowRow(requesterId, targetId) {
    const result = await db.execute({
        sql: 'SELECT * FROM follows WHERE requester_id = ? AND target_id = ?',
        args: [requesterId, targetId]
    });
    return result.rows[0] || null;
}

async function getFollowRequestById(id) {
    const result = await db.execute({ sql: 'SELECT * FROM follows WHERE id = ?', args: [id] });
    return result.rows[0] || null;
}

async function acceptFollowRequest(id) {
    await db.execute({
        sql: `UPDATE follows SET status = 'accepted', responded_at = ? WHERE id = ? AND status = 'pending'`,
        args: [Date.now(), id]
    });
}

// Used for: target declining a pending request, requester cancelling their
// own pending request, and either side unfollowing an accepted one — all the
// same operation (delete the row) with different callers checking permission.
async function deleteFollowRow(id) {
    await db.execute({ sql: 'DELETE FROM follows WHERE id = ?', args: [id] });
}

async function getPendingRequestsForUser(userId) {
    const result = await db.execute({
        sql: `SELECT f.id, f.created_at, u.username, u.name, u.photo_url
              FROM follows f JOIN users u ON u.id = f.requester_id
              WHERE f.target_id = ? AND f.status = 'pending'
              ORDER BY f.created_at DESC`,
        args: [userId]
    });
    return result.rows;
}

async function getFollowCounts(userId) {
    const [followers, following] = await Promise.all([
        db.execute({ sql: `SELECT COUNT(*) as count FROM follows WHERE target_id = ? AND status = 'accepted'`, args: [userId] }),
        db.execute({ sql: `SELECT COUNT(*) as count FROM follows WHERE requester_id = ? AND status = 'accepted'`, args: [userId] })
    ]);
    return { followers: followers.rows[0].count, following: following.rows[0].count };
}

async function getFollowersList(userId) {
    const result = await db.execute({
        sql: `SELECT u.username, u.name, u.photo_url FROM follows f JOIN users u ON u.id = f.requester_id
              WHERE f.target_id = ? AND f.status = 'accepted' ORDER BY f.responded_at DESC`,
        args: [userId]
    });
    return result.rows;
}

async function getFollowingList(userId) {
    const result = await db.execute({
        sql: `SELECT u.username, u.name, u.photo_url FROM follows f JOIN users u ON u.id = f.target_id
              WHERE f.requester_id = ? AND f.status = 'accepted' ORDER BY f.responded_at DESC`,
        args: [userId]
    });
    return result.rows;
}

// ---------- Bot main menu + FAQ ----------
// Same content as the about.html guide, condensed for chat bubbles. Kept as
// one source of Q&A pairs so the FAQ list and each answer screen are built
// from the same data instead of duplicating text per callback branch.
const BOT_FAQ = [
    { id: 'register', q: "Ro'yxatdan qanday o'taman?", a: "Saytda <b>Ro'yxatdan o'tish</b> sahifasida email yoki telefon raqami orqali ro'yxatdan o'tishingiz mumkin. Telefon tanlasangiz, tasdiqlash kodi shu bot orqali keladi." },
    { id: 'reset', q: 'Parolni unutdim, nima qilaman?', a: "Saytdagi <b>Parolni tiklash</b> sahifasida ro'yxatdan qanday o'tgan bo'lsangiz o'sha usulni tanlang. Telefon bilan ro'yxatdan o'tganlar uchun tiklash kodi ham shu bot orqali yuboriladi." },
    { id: 'events', q: 'Tadbirlarni qanday topaman?', a: "Saytdagi <b>Tadbirlar</b> bo'limida barcha kelayotgan tadbirlarni ko'rishingiz mumkin. Ro'yxatdan o'tib, tadbir kunida QR-chiptangiz orqali kirasiz." },
    { id: 'communities', q: 'Jamoalarga qanday qo\'shilaman?', a: "<b>Jamoalar</b> bo'limida qiziqishingizga mos guruhni tanlab \"Qo'shilish\"ni bosing. O'z jamoangizni ham yaratishingiz mumkin." },
    { id: 'follow', q: 'Odamlarni qanday kuzataman?', a: "Birovning profiliga kirib \"Kuzatish\"ni bossangiz, so'rov yuboriladi. Ular qabul qilgach, kuzatuvchisiga aylanasiz — bu ikki tomonlama emas." },
    { id: 'notify', q: 'Bildirishnomalarni qanday sozlayman?', a: "Profil sahifangizdagi sozlamalarda push va Telegram bildirishnomalarini alohida yoqishingiz mumkin." },
    { id: 'certificate', q: "Sertifikatimni qayerdan olaman?", a: "Telegram'ni hisobingizga ulagan bo'lsangiz, shu botda <b>🎓 Sertifikatlarim</b> tugmasini bosing yoki <b>/sertifikatlarim</b> deb yozing — sertifikatingiz istalgan vaqt, istagancha marta qayta yuboriladi. Saytda esa <b>Profil → Mening sertifikatlarim</b> bo'limidan yuklab olishingiz mumkin." },
    { id: 'support', q: 'Yordam kerak bo\'lsa nima qilaman?', a: "Shu botga xohlagan xabaringizni yozing — jamoamizga to'g'ridan-to'g'ri yetadi va tez orada javob berishadi." }
];

function botMainMenuKeyboard() {
    return {
        inline_keyboard: [
            [{ text: '❓ Tez-tez so\'raladigan savollar', callback_data: 'menu:faq' }],
            [{ text: '🔗 Hisobni ulash', callback_data: 'menu:link' }, { text: '🆘 Yordam so\'rash', callback_data: 'menu:help' }],
            [{ text: '🎓 Sertifikatlarim', callback_data: 'menu:certs' }],
            [{ text: '🌐 Saytga o\'tish', url: SITE_URL }]
        ]
    };
}

function botMainMenuText() {
    return `👋 <b>BirMillat botiga xush kelibsiz!</b>\n\n` +
        `Bu yerdan yangi tadbirlar va maqolalar haqida xabardor bo'lasiz, profilingizga oid bildirishnomalarni olasiz va yordam so'rashingiz mumkin.\n\n` +
        `Quyidagi tugmalardan birini tanlang 👇`;
}

function botFaqListKeyboard() {
    const rows = BOT_FAQ.map(item => ([{ text: item.q, callback_data: `faq:${item.id}` }]));
    rows.push([{ text: '⬅️ Bosh menyu', callback_data: 'menu:main' }]);
    return { inline_keyboard: rows };
}

function botFaqAnswerKeyboard() {
    return { inline_keyboard: [[{ text: '⬅️ Savollarga qaytish', callback_data: 'menu:faq' }]] };
}

// ---------- Support chat helpers ----------
async function recordSupportMessage({ telegramChatId, websiteUsername, direction, content, adminMessageId }) {
    const result = await db.execute({
        sql: `INSERT INTO support_messages (telegram_chat_id, website_username, direction, content, admin_message_id, created_at)
              VALUES (?, ?, ?, ?, ?, ?)`,
        args: [telegramChatId, websiteUsername || null, direction, content || null, adminMessageId != null ? String(adminMessageId) : null, Date.now()]
    });
    return Number(result.lastInsertRowid);
}

// Message ids are only unique per Telegram chat, so copies of a support request
// sent to the other admin accounts are tracked with their chat id too.
async function saveSupportAdminCopy(adminChatId, adminMessageId, telegramChatId, websiteUsername) {
    await db.execute({
        sql: `INSERT INTO support_admin_copies (admin_chat_id, admin_message_id, telegram_chat_id, website_username)
              VALUES (?, ?, ?, ?)`,
        args: [String(adminChatId), String(adminMessageId), String(telegramChatId), websiteUsername || null]
    });
}
async function findSupportThreadForAdminReply(adminChatId, adminMessageId) {
    if (String(adminChatId) !== TELEGRAM_ADMIN_CHAT_ID) {
        const copy = await db.execute({
            sql: `SELECT telegram_chat_id, website_username FROM support_admin_copies WHERE admin_chat_id = ? AND admin_message_id = ? LIMIT 1`,
            args: [String(adminChatId), String(adminMessageId)]
        });
        return copy.rows[0] || null;
    }
    return findSupportThreadByAdminMessageId(adminMessageId);
}
async function findSupportThreadByAdminMessageId(adminMessageId) {
    const result = await db.execute({
        sql: `SELECT * FROM support_messages WHERE admin_message_id = ? ORDER BY created_at DESC LIMIT 1`,
        args: [String(adminMessageId)]
    });
    return result.rows[0] || null;
}

// The thread the admin most recently received an inbound message on — lets
// the admin just type a reply without using Telegram's native Reply feature
// every time, the way anonymous-relay bots work. Reply-to-message still
// works too, and is the only way to target an older thread.
async function getMostRecentSupportThread() {
    const result = await db.execute({
        sql: `SELECT * FROM support_messages WHERE direction = 'in' ORDER BY created_at DESC LIMIT 1`
    });
    return result.rows[0] || null;
}

function calculateAge(birthdateStr) {
    if (!birthdateStr) return null;
    const birth = new Date(birthdateStr);
    if (isNaN(birth.getTime())) return null;
    const now = new Date();
    let age = now.getFullYear() - birth.getFullYear();
    const monthDiff = now.getMonth() - birth.getMonth();
    if (monthDiff < 0 || (monthDiff === 0 && now.getDate() < birth.getDate())) {
        age--;
    }
    return age;
}

async function getAllUsersExcept(username) {
    const result = await db.execute({
        sql: 'SELECT username, name, bio, interests, photo_url, birthdate, region FROM users WHERE username != ?',
        args: [username]
    });
    return result.rows;
}

async function searchUsers(currentUsername, query) {
    // Matches against username, name, and the raw interests JSON text (simple substring match)
    const likeQuery = `%${query}%`;
    // If the query looks like a BM ID, also match on it (and list ID matches first)
    const idDigits = parseBmIdQuery(query);
    const idLike = idDigits ? `#BM${idDigits}%` : null;
    const result = await db.execute({
        sql: `SELECT username, name, bio, interests, photo_url, birthdate, region, bm_id FROM users
              WHERE username != ?
              AND (username LIKE ? OR name LIKE ? OR interests LIKE ?${idLike ? ' OR bm_id LIKE ?' : ''})
              ${idLike ? 'ORDER BY (bm_id LIKE ?) DESC, id' : ''}
              LIMIT 50`,
        args: idLike
            ? [currentUsername, likeQuery, likeQuery, likeQuery, idLike, idLike]
            : [currentUsername, likeQuery, likeQuery, likeQuery]
    });
    return result.rows;
}

async function getUsersByCategory(currentUsername, category) {
    const likeQuery = `%${category}%`;
    const result = await db.execute({
        sql: `SELECT username, name, bio, interests, photo_url, birthdate, region FROM users
              WHERE username != ? AND interests LIKE ?
              LIMIT 50`,
        args: [currentUsername, likeQuery]
    });
    return result.rows;
}

async function saveMessage(senderId, receiverId, content, replyToId = null) {
    const createdAt = Date.now();
    const result = await db.execute({
        sql: `INSERT INTO messages (sender_id, receiver_id, content, created_at, is_read, reply_to_id)
              VALUES (?, ?, ?, ?, 0, ?)`,
        args: [senderId, receiverId, content, createdAt, replyToId]
    });
    return { id: Number(result.lastInsertRowid), senderId, receiverId, content, createdAt, replyToId };
}

async function getConversation(userIdA, userIdB) {
    // The NEWEST 200 messages, returned oldest-first for display. (Previously
    // this took the oldest 200, so long chats stopped showing new messages.)
    // The LEFT JOIN pulls in the quoted message for replies.
    const result = await db.execute({
        sql: `SELECT * FROM (
                  SELECT m.id, m.sender_id, m.receiver_id, m.content, m.created_at, m.is_read, m.is_deleted,
                         m.reply_to_id,
                         r.content AS reply_content, r.sender_id AS reply_sender_id, r.is_deleted AS reply_is_deleted
                  FROM messages m
                  LEFT JOIN messages r ON r.id = m.reply_to_id
                  WHERE (m.sender_id = ? AND m.receiver_id = ?) OR (m.sender_id = ? AND m.receiver_id = ?)
                  ORDER BY m.created_at DESC, m.id DESC
                  LIMIT 200
              ) ORDER BY created_at ASC, id ASC`,
        args: [userIdA, userIdB, userIdB, userIdA]
    });
    return result.rows;
}

// Soft delete — keeps the row (so the conversation's shape/order doesn't
// shift) but blanks the content and flags it, so the UI can show a
// "message deleted" placeholder instead of the real text.
async function deleteMessage(id, requesterId) {
    const result = await db.execute({
        sql: `UPDATE messages SET is_deleted = 1, content = '' WHERE id = ? AND sender_id = ?`,
        args: [id, requesterId]
    });
    return result.rowsAffected > 0;
}

async function getConversationList(userId) {
    // Latest message per counterpart, newest conversations first, plus how many
    // of their messages are still unread by this user.
    const result = await db.execute({
        sql: `
            SELECT u.id AS other_id, u.username, u.name, u.photo_url,
                   m.content AS last_message, m.created_at AS last_time,
                   m.sender_id AS last_sender_id, m.is_deleted AS last_is_deleted,
                   (SELECT COUNT(*) FROM messages x
                     WHERE x.sender_id = latest.other_id AND x.receiver_id = ?
                       AND COALESCE(x.is_read, 0) = 0 AND COALESCE(x.is_deleted, 0) = 0) AS unread
            FROM (
                SELECT
                    CASE WHEN sender_id = ? THEN receiver_id ELSE sender_id END AS other_id,
                    MAX(created_at) AS max_time
                FROM messages
                WHERE sender_id = ? OR receiver_id = ?
                GROUP BY other_id
            ) latest
            JOIN messages m ON (
                ((m.sender_id = ? AND m.receiver_id = latest.other_id) OR
                 (m.sender_id = latest.other_id AND m.receiver_id = ?))
                AND m.created_at = latest.max_time
            )
            JOIN users u ON u.id = latest.other_id
            ORDER BY m.created_at DESC
        `,
        args: [userId, userId, userId, userId, userId, userId]
    });
    return result.rows;
}

// Returns how many messages were newly marked as read.
async function markMessagesRead(senderId, receiverId) {
    const result = await db.execute({
        sql: `UPDATE messages SET is_read = 1 WHERE sender_id = ? AND receiver_id = ? AND COALESCE(is_read, 0) = 0`,
        args: [senderId, receiverId]
    });
    return result.rowsAffected || 0;
}

// ---------- Articles ("Maqolalar") ----------
async function createArticle(authorId, title, content) {
    const result = await db.execute({
        sql: `INSERT INTO articles (author_id, title, content, created_at) VALUES (?, ?, ?, ?)`,
        args: [authorId, title, content, Date.now()]
    });
    return Number(result.lastInsertRowid);
}

async function listArticles() {
    const result = await db.execute(`
        SELECT articles.*, users.username AS author_username, users.name AS author_name, users.photo_url AS author_photo,
               (SELECT COUNT(*) FROM article_likes WHERE article_likes.article_id = articles.id) AS like_count
        FROM articles JOIN users ON users.id = articles.author_id
        ORDER BY articles.created_at DESC
    `);
    return result.rows;
}

async function getArticleById(id) {
    const result = await db.execute({
        sql: `
            SELECT articles.*, users.username AS author_username, users.name AS author_name, users.photo_url AS author_photo,
                   (SELECT COUNT(*) FROM article_likes WHERE article_likes.article_id = articles.id) AS like_count
            FROM articles JOIN users ON users.id = articles.author_id
            WHERE articles.id = ?
        `,
        args: [id]
    });
    return result.rows[0] || null;
}

async function deleteArticle(id) {
    return db.execute({ sql: 'DELETE FROM articles WHERE id = ?', args: [id] });
}

async function isArticleLiked(articleId, userId) {
    const result = await db.execute({
        sql: 'SELECT 1 FROM article_likes WHERE article_id = ? AND user_id = ?',
        args: [articleId, userId]
    });
    return result.rows.length > 0;
}

async function likeArticle(articleId, userId) {
    return db.execute({
        sql: `INSERT OR IGNORE INTO article_likes (article_id, user_id, created_at) VALUES (?, ?, ?)`,
        args: [articleId, userId, Date.now()]
    });
}

async function unlikeArticle(articleId, userId) {
    return db.execute({
        sql: 'DELETE FROM article_likes WHERE article_id = ? AND user_id = ?',
        args: [articleId, userId]
    });
}

async function createArticleReport(articleId, reporterId, reason) {
    try {
        await db.execute({
            sql: `INSERT INTO article_reports (article_id, reporter_id, reason, created_at) VALUES (?, ?, ?, ?)`,
            args: [articleId, reporterId, reason || null, Date.now()]
        });
        return true;
    } catch (e) {
        return false; // already reported by this user — treated as a harmless no-op, not an error
    }
}

// Deletes the article and issues one warning to its author. At 3 warnings,
// the author is auto-banned via the same setUserBlocked() used by the
// existing Telegram /block command (destroys their active sessions too).
async function deleteArticleAndWarnAuthor(articleId) {
    const article = await getArticleById(articleId);
    if (!article) return { ok: false, reason: 'not_found' };

    await deleteArticle(articleId);

    await db.execute({
        sql: 'UPDATE users SET warning_count = warning_count + 1 WHERE id = ?',
        args: [article.author_id]
    });
    const warningResult = await db.execute({
        sql: 'SELECT warning_count FROM users WHERE id = ?',
        args: [article.author_id]
    });
    const newWarningCount = warningResult.rows[0] ? warningResult.rows[0].warning_count : 0;

    let banned = false;
    if (newWarningCount >= 3) {
        await setUserBlocked(article.author_username, true);
        banned = true;
    }

    return { ok: true, article, newWarningCount, banned };
}

// ---------- Events ----------
async function createEvent({ creatorId, title, description, category, mode, location, eventDate, capacity, socialLink, mapLink, planLink, registrationQuestions }) {
    const result = await db.execute({
        sql: `INSERT INTO events (creator_id, title, description, category, mode, location, event_date, capacity, social_link, map_link, plan_link, registration_questions, status, created_at)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)`,
        args: [creatorId, title, description, category, mode, location, eventDate, capacity || null, socialLink || null, mapLink || null, planLink || null,
            registrationQuestions && registrationQuestions.length ? JSON.stringify(registrationQuestions) : null, Date.now()]
    });
    return Number(result.lastInsertRowid);
}

async function getEventById(id) {
    const result = await db.execute({
        sql: `SELECT events.*, users.username AS creator_username, users.name AS creator_name, users.photo_url AS creator_photo
              FROM events JOIN users ON users.id = events.creator_id
              WHERE events.id = ?`,
        args: [id]
    });
    return result.rows[0] || null;
}

// An event counts as "current" for 24 hours after its start time: it stays under upcoming events,
// attendees can still show their QR ticket and organizers can still scan it. Only after that does it
// move to the past-events list and check-in closes.
const EVENT_LIVE_WINDOW_MS = 24 * 60 * 60 * 1000;
function isEventOver(event) { return Number(event.event_date) + EVENT_LIVE_WINDOW_MS < Date.now(); }

// Everything that has started (even if still inside the 24h window) - used by the admin bot for certificates.
async function getStartedEvents(limit) {
    const result = await db.execute({
        sql: `SELECT events.* FROM events WHERE events.status = 'approved' AND events.event_date < ? ORDER BY events.event_date DESC LIMIT ?`,
        args: [Date.now(), limit]
    });
    return result.rows;
}

async function getApprovedEvents(category) {
    const now = Date.now() - EVENT_LIVE_WINDOW_MS;
    if (category) {
        const result = await db.execute({
            sql: `SELECT events.*, users.username AS creator_username, users.name AS creator_name,
                         (SELECT COUNT(*) FROM event_attendees WHERE event_attendees.event_id = events.id) AS attendee_count
                  FROM events JOIN users ON users.id = events.creator_id
                  WHERE events.status = 'approved' AND events.event_date >= ? AND events.category = ?
                  ORDER BY events.event_date ASC`,
            args: [now, category]
        });
        return result.rows;
    }
    const result = await db.execute({
        sql: `SELECT events.*, users.username AS creator_username, users.name AS creator_name,
                     (SELECT COUNT(*) FROM event_attendees WHERE event_attendees.event_id = events.id) AS attendee_count
              FROM events JOIN users ON users.id = events.creator_id
              WHERE events.status = 'approved' AND events.event_date >= ?
              ORDER BY events.event_date ASC`,
        args: [now]
    });
    return result.rows;
}

async function getPastEvents(category, limit) {
    const now = Date.now() - EVENT_LIVE_WINDOW_MS;
    const sql = category
        ? `SELECT events.*, users.username AS creator_username, users.name AS creator_name,
                  (SELECT COUNT(*) FROM event_attendees WHERE event_attendees.event_id = events.id) AS attendee_count
           FROM events JOIN users ON users.id = events.creator_id
           WHERE events.status = 'approved' AND events.event_date < ? AND events.category = ?
           ORDER BY events.event_date DESC
           LIMIT ?`
        : `SELECT events.*, users.username AS creator_username, users.name AS creator_name,
                  (SELECT COUNT(*) FROM event_attendees WHERE event_attendees.event_id = events.id) AS attendee_count
           FROM events JOIN users ON users.id = events.creator_id
           WHERE events.status = 'approved' AND events.event_date < ?
           ORDER BY events.event_date DESC
           LIMIT ?`;
    const args = category ? [now, category, limit] : [now, limit];
    const result = await db.execute({ sql, args });
    return result.rows;
}

async function setEventRecap(id, { recapImageUrl, recapNote }) {
    return db.execute({
        sql: 'UPDATE events SET recap_image_url = ?, recap_note = ? WHERE id = ?',
        args: [recapImageUrl, recapNote, id]
    });
}

async function setEventStatus(id, status) {
    return db.execute({ sql: 'UPDATE events SET status = ? WHERE id = ?', args: [status, id] });
}

async function deleteEventCascade(id) {
    await db.execute({ sql: 'DELETE FROM event_reviews WHERE event_id = ?', args: [id] });
    await db.execute({ sql: 'DELETE FROM event_team_posts WHERE event_id = ?', args: [id] });
    await db.execute({ sql: 'DELETE FROM event_checkins WHERE event_id = ?', args: [id] });
    await db.execute({ sql: 'DELETE FROM event_coordinators WHERE event_id = ?', args: [id] });
    await db.execute({ sql: 'DELETE FROM event_attendees WHERE event_id = ?', args: [id] });
    await db.execute({ sql: 'DELETE FROM events WHERE id = ?', args: [id] });
}

async function updateEvent(id, { title, description, category, mode, location, eventDate, capacity, socialLink, mapLink, planLink, registrationQuestions }) {
    return db.execute({
        sql: `UPDATE events SET title = ?, description = ?, category = ?, mode = ?, location = ?,
              event_date = ?, capacity = ?, social_link = ?, map_link = ?, plan_link = ?, registration_questions = ? WHERE id = ?`,
        args: [title, description, category, mode, location, eventDate, capacity || null, socialLink || null, mapLink || null, planLink || null,
            registrationQuestions && registrationQuestions.length ? JSON.stringify(registrationQuestions) : null, id]
    });
}

// Google-Forms-style registration form an organizer can optionally add to
// their event. Question types: text (short answer), paragraph (long answer),
// choice (pick one), checkbox (pick several), dropdown (pick one from a list).
// Capped at 10 questions; choice-type questions need 2-10 options. Questions
// without a type are treated as short answers, so events created before
// question types existed keep working.
const QUESTION_TYPES = ['text', 'paragraph', 'choice', 'checkbox', 'dropdown'];
const OPTION_TYPES = ['choice', 'checkbox', 'dropdown'];
function sanitizeRegistrationQuestions(input) {
    if (input === undefined || input === null || input === '') return [];
    let arr = input;
    if (typeof arr === 'string') {
        try { arr = JSON.parse(arr); } catch (e) { return null; }
    }
    if (!Array.isArray(arr)) return null;
    if (arr.length > 10) return null;
    const cleaned = [];
    const usedIds = new Set();
    for (const q of arr) {
        const label = typeof q === 'string' ? q : (q && q.label);
        if (typeof label !== 'string' || !label.trim()) return null;
        if (label.trim().length > 120) return null;

        const type = (q && QUESTION_TYPES.includes(q.type)) ? q.type : 'text';
        let options;
        if (OPTION_TYPES.includes(type)) {
            if (!q || !Array.isArray(q.options)) return null;
            options = [];
            for (const o of q.options) {
                if (typeof o !== 'string') return null;
                const t = o.trim();
                if (!t) continue;
                if (t.length > 80) return null;
                if (!options.includes(t)) options.push(t);
            }
            if (options.length < 2 || options.length > 10) return null;
        }

        // Keep an existing id (so attendees' saved answers stay attached when
        // an organizer edits the form), but only if it looks like one of ours.
        let id = (q && typeof q.id === 'string' && /^[a-z0-9]{3,16}$/i.test(q.id)) ? q.id : null;
        if (!id || usedIds.has(id)) id = Math.random().toString(36).slice(2, 10);
        usedIds.add(id);

        const item = { id, label: label.trim(), type, required: !!(q && q.required) };
        if (options) item.options = options;
        cleaned.push(item);
    }
    return cleaned;
}

// ---------- Full name (printed on certificates) ----------
// Required for every event registration. Plain Latin letters only: certificate images are drawn with a
// bitmap font that has no Cyrillic. Karakalpak letters such as a-acute / g-acute / n-acute are folded to a / g / n.
function normalizeFullName(raw) {
    let s = String(raw == null ? '' : raw).normalize('NFD').replace(/[\u0300-\u036f]/g, '')
        .replace(/\u0131/g, 'i').replace(/\u0130/g, 'I')
        .replace(/[\u02bb\u02bc\u02b9\u2018\u2019\u2032\u0060\u00b4]/g, "'")
        .replace(/\s+/g, ' ').trim();
    if (!s) return { ok: false, error: "To'liq ism sharifingizni kiriting" };
    if (s.length > 80) return { ok: false, error: "Ism juda uzun (80 belgidan oshmasin)" };
    if (!/^[A-Za-z][A-Za-z' .\-]*$/.test(s)) return { ok: false, error: "Ismni lotin harflarida yozing (masalan: Aliyev Vali)" };
    if (s.split(' ').filter(w => /[A-Za-z]{2,}/.test(w)).length < 2) {
        return { ok: false, error: "Ism va familiyangizni to'liq yozing (kamida ikkita so'z)" };
    }
    // ALL CAPS or all lowercase gets tidied up; anything already mixed-case is left exactly as typed.
    if (s === s.toLowerCase() || s === s.toUpperCase()) {
        s = s.split(' ').map(w => w.split('-').map(p => p ? p.charAt(0).toUpperCase() + p.slice(1).toLowerCase() : p).join('-')).join(' ');
    }
    return { ok: true, value: s };
}

async function joinEvent(eventId, userId, answers, fullName) {
    return db.execute({
        sql: `INSERT INTO event_attendees (event_id, user_id, joined_at, answers, full_name) VALUES (?, ?, ?, ?, ?)
              ON CONFLICT(event_id, user_id) DO UPDATE SET answers = excluded.answers,
                  full_name = COALESCE(excluded.full_name, event_attendees.full_name)`,
        args: [eventId, userId, Date.now(), answers ? JSON.stringify(answers) : null, fullName || null]
    });
}

async function leaveEvent(eventId, userId) {
    return db.execute({
        sql: `DELETE FROM event_attendees WHERE event_id = ? AND user_id = ?`,
        args: [eventId, userId]
    });
}

async function getEventAttendees(eventId) {
    const result = await db.execute({
        sql: `SELECT users.id, users.username, users.name, users.photo_url, event_attendees.answers, event_attendees.full_name FROM event_attendees
              JOIN users ON users.id = event_attendees.user_id
              WHERE event_attendees.event_id = ?
              ORDER BY event_attendees.joined_at ASC`,
        args: [eventId]
    });
    return result.rows.map(r => ({ ...r, answers: r.answers ? JSON.parse(r.answers) : null }));
}

// Only people who actually checked in at the door (organizer scanned their
// QR pass) — this is who certificates go to, not everyone who registered.
async function getCheckedInAttendees(eventId) {
    const result = await db.execute({
        sql: `SELECT users.id, users.username, users.name, users.photo_url, users.email, users.telegram_chat_id,
                     event_attendees.answers, event_attendees.certificate_delivery, event_attendees.full_name
              FROM event_checkins
              JOIN users ON users.id = event_checkins.user_id
              LEFT JOIN event_attendees ON event_attendees.event_id = event_checkins.event_id AND event_attendees.user_id = event_checkins.user_id
              WHERE event_checkins.event_id = ? AND event_checkins.status = 'checked_in'
              ORDER BY event_checkins.checked_in_at ASC`,
        args: [eventId]
    });
    return result.rows.map(r => ({ ...r, answers: r.answers ? JSON.parse(r.answers) : null }));
}

async function setCertificateDeliveryPreference(eventId, userId, method) {
    await db.execute({
        sql: `UPDATE event_attendees SET certificate_delivery = ? WHERE event_id = ? AND user_id = ?`,
        args: [method, eventId, userId]
    });
}

async function isUserAttending(eventId, userId) {
    const result = await db.execute({
        sql: `SELECT 1 FROM event_attendees WHERE event_id = ? AND user_id = ?`,
        args: [eventId, userId]
    });
    return result.rows.length > 0;
}

// ---------- Event registration gate ----------
// Registering for an event requires (1) a working way for us to actually
// reach the person with a reminder — push notifications or Telegram, either
// is enough — and (2) having confirmed they follow the official channel.
// This exists because organizers had no reliable way to remind people who'd
// registered and then forgot; a QR code alone proved nothing about whether
// we could reach them again before the event.
const OFFICIAL_TELEGRAM_CHANNEL = 'https://t.me/birmillatUZB';
const OFFICIAL_INSTAGRAM = 'https://instagram.com/birmillat.uz';

async function hasPushSubscription(userId) {
    const result = await db.execute({ sql: 'SELECT 1 FROM push_subscriptions WHERE user_id = ? LIMIT 1', args: [userId] });
    return result.rows.length > 0;
}

async function getEventRegistrationGate(userId) {
    const user = await getUserById(userId);
    const hasNotifChannel = !!user.telegram_chat_id || await hasPushSubscription(userId);
    const hasFollowedChannel = !!user.followed_channel_at;
    return {
        hasNotifChannel,
        hasFollowedChannel,
        ready: hasNotifChannel && hasFollowedChannel,
        telegramChannelUrl: OFFICIAL_TELEGRAM_CHANNEL,
        instagramUrl: OFFICIAL_INSTAGRAM
    };
}

// ---------- Event organizing team ----------
async function isEventManager(eventId, userId) {
    const event = await getEventById(eventId);
    if (!event) return false;
    if (event.creator_id === userId) return true;
    const result = await db.execute({
        sql: `SELECT 1 FROM event_coordinators WHERE event_id = ? AND user_id = ?`,
        args: [eventId, userId]
    });
    return result.rows.length > 0;
}

async function getEventCoordinators(eventId) {
    const result = await db.execute({
        sql: `SELECT event_coordinators.id, event_coordinators.role_label, users.username, users.name, users.photo_url
              FROM event_coordinators JOIN users ON users.id = event_coordinators.user_id
              WHERE event_coordinators.event_id = ?
              ORDER BY event_coordinators.created_at ASC`,
        args: [eventId]
    });
    return result.rows;
}

async function addEventCoordinator(eventId, userId, roleLabel, addedBy) {
    return db.execute({
        sql: `INSERT INTO event_coordinators (event_id, user_id, role_label, added_by, created_at) VALUES (?, ?, ?, ?, ?)`,
        args: [eventId, userId, roleLabel, addedBy, Date.now()]
    });
}

async function removeEventCoordinator(coordinatorId, eventId) {
    return db.execute({
        sql: `DELETE FROM event_coordinators WHERE id = ? AND event_id = ?`,
        args: [coordinatorId, eventId]
    });
}

// ---------- Team posts (organizer gallery) ----------
async function getEventTeamPosts(eventId) {
    const result = await db.execute({
        sql: `SELECT event_team_posts.*, users.username, users.name, users.photo_url
              FROM event_team_posts JOIN users ON users.id = event_team_posts.author_id
              WHERE event_team_posts.event_id = ?
              ORDER BY event_team_posts.created_at DESC`,
        args: [eventId]
    });
    return result.rows;
}

async function createEventTeamPost(eventId, authorId, imageUrls, caption) {
    const urls = imageUrls || [];
    const result = await db.execute({
        sql: `INSERT INTO event_team_posts (event_id, author_id, image_url, image_urls, caption, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
        args: [eventId, authorId, urls[0] || null, urls.length ? JSON.stringify(urls) : null, caption || null, Date.now()]
    });
    return Number(result.lastInsertRowid);
}

async function deleteEventTeamPost(postId, eventId) {
    return db.execute({ sql: `DELETE FROM event_team_posts WHERE id = ? AND event_id = ?`, args: [postId, eventId] });
}

// ---------- Participant feedback ----------
async function getEventReviews(eventId) {
    const result = await db.execute({
        sql: `SELECT event_reviews.*, users.username, users.name, users.photo_url
              FROM event_reviews JOIN users ON users.id = event_reviews.user_id
              WHERE event_reviews.event_id = ?
              ORDER BY event_reviews.created_at DESC`,
        args: [eventId]
    });
    return result.rows;
}

async function upsertEventReview(eventId, userId, text, imageUrl) {
    return db.execute({
        sql: `INSERT INTO event_reviews (event_id, user_id, text, image_url, created_at) VALUES (?, ?, ?, ?, ?)
              ON CONFLICT(event_id, user_id) DO UPDATE SET text = excluded.text,
                  image_url = COALESCE(excluded.image_url, event_reviews.image_url)`,
        args: [eventId, userId, text || null, imageUrl || null, Date.now()]
    });
}

// ---------- QR check-in ----------
function generateCheckinToken() {
    return crypto.randomBytes(20).toString('hex');
}

async function createEventCheckin(eventId, userId) {
    const token = generateCheckinToken();
    await db.execute({
        sql: `INSERT INTO event_checkins (event_id, user_id, token, status, created_at) VALUES (?, ?, ?, 'pending', ?)
              ON CONFLICT(event_id, user_id) DO NOTHING`,
        args: [eventId, userId, token, Date.now()]
    });
    return getEventCheckinByUser(eventId, userId);
}

async function getEventCheckinByUser(eventId, userId) {
    const result = await db.execute({
        sql: `SELECT * FROM event_checkins WHERE event_id = ? AND user_id = ?`,
        args: [eventId, userId]
    });
    return result.rows[0] || null;
}

async function getEventCheckinByToken(token) {
    const result = await db.execute({
        sql: `SELECT event_checkins.*, users.username, users.name, users.photo_url,
                     events.title AS event_title, events.event_date, events.creator_id
              FROM event_checkins
              JOIN users ON users.id = event_checkins.user_id
              JOIN events ON events.id = event_checkins.event_id
              WHERE event_checkins.token = ?`,
        args: [token]
    });
    return result.rows[0] || null;
}

async function markCheckinAsUsed(token, checkedInBy) {
    return db.execute({
        sql: `UPDATE event_checkins SET status = 'checked_in', checked_in_at = ?, checked_in_by = ?
              WHERE token = ? AND status = 'pending'`,
        args: [Date.now(), checkedInBy, token]
    });
}

// Verifies a Cloudflare Turnstile response token server-side before a QR pass
// is minted, so the check-in flow can't be spammed into generating throwaway
// passes. Returns true/false; never throws.
// ---------- Home page announcements (admin-only, via Telegram bot) ----------
async function createHomePost({ content, imageUrl }) {
    const result = await db.execute({
        sql: `INSERT INTO home_posts (content, image_url, created_at, is_active) VALUES (?, ?, ?, 1)`,
        args: [content, imageUrl || null, Date.now()]
    });
    return Number(result.lastInsertRowid);
}

async function getLatestActiveHomePost() {
    const result = await db.execute(`SELECT * FROM home_posts WHERE is_active = 1 ORDER BY created_at DESC LIMIT 1`);
    return result.rows[0] || null;
}

async function deactivateAllHomePosts() {
    return db.execute(`UPDATE home_posts SET is_active = 0 WHERE is_active = 1`);
}

async function verifyTurnstile(token, remoteip) {
    const secret = process.env.TURNSTILE_SECRET_KEY;
    if (!secret) {
        // Not configured — fail open in dev, but log loudly so it's obvious
        // in production logs that the captcha step isn't actually protecting anything.
        console.warn('TURNSTILE_SECRET_KEY not set — skipping captcha verification');
        return true;
    }
    if (!token) return false;
    try {
        const params = new URLSearchParams();
        params.append('secret', secret);
        params.append('response', token);
        if (remoteip) params.append('remoteip', remoteip);
        const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
            method: 'POST',
            body: params
        });
        const data = await res.json();
        return !!data.success;
    } catch (err) {
        console.error('Turnstile verification error:', err);
        return false;
    }
}

// ---------- Volunteer opportunities ----------
async function getVolunteerOpportunities({ mode, city, search, limit = 50 }) {
    const conditions = [`vo.status = 'active'`];
    const args = [];
    if (mode) { conditions.push('vo.mode = ?'); args.push(mode); }
    if (city) { conditions.push('vo.city = ?'); args.push(city); }
    if (search) { conditions.push('(vo.title LIKE ? OR vo.description LIKE ?)'); args.push(`%${search}%`, `%${search}%`); }
    args.push(limit);
    const result = await db.execute({
        sql: `SELECT vo.*, users.username AS creator_username, users.name AS creator_name, users.photo_url AS creator_photo,
                     (SELECT COUNT(*) FROM volunteer_responses WHERE opportunity_id = vo.id) AS response_count
              FROM volunteer_opportunities vo JOIN users ON users.id = vo.creator_id
              WHERE ${conditions.join(' AND ')}
              ORDER BY vo.created_at DESC
              LIMIT ?`,
        args
    });
    return result.rows;
}

async function getVolunteerOpportunityById(id) {
    const result = await db.execute({
        sql: `SELECT vo.*, users.username AS creator_username, users.name AS creator_name, users.photo_url AS creator_photo
              FROM volunteer_opportunities vo JOIN users ON users.id = vo.creator_id
              WHERE vo.id = ?`,
        args: [id]
    });
    return result.rows[0] || null;
}

async function createVolunteerOpportunity({ creatorId, title, description, mode, city, socialLink }) {
    const result = await db.execute({
        sql: `INSERT INTO volunteer_opportunities (creator_id, title, description, mode, city, social_link, status, created_at)
              VALUES (?, ?, ?, ?, ?, ?, 'active', ?)`,
        args: [creatorId, title, description, mode, city || null, socialLink || null, Date.now()]
    });
    return Number(result.lastInsertRowid);
}

async function setVolunteerOpportunityStatus(id, status) {
    return db.execute({ sql: `UPDATE volunteer_opportunities SET status = ? WHERE id = ?`, args: [status, id] });
}

async function deleteVolunteerOpportunityCascade(id) {
    await db.execute({ sql: 'DELETE FROM volunteer_responses WHERE opportunity_id = ?', args: [id] });
    await db.execute({ sql: 'DELETE FROM volunteer_opportunities WHERE id = ?', args: [id] });
}

async function getVolunteerResponseCount(opportunityId) {
    const result = await db.execute({
        sql: `SELECT COUNT(*) AS n FROM volunteer_responses WHERE opportunity_id = ?`,
        args: [opportunityId]
    });
    return Number(result.rows[0].n) || 0;
}

async function hasUserResponded(opportunityId, userId) {
    const result = await db.execute({
        sql: `SELECT 1 FROM volunteer_responses WHERE opportunity_id = ? AND user_id = ?`,
        args: [opportunityId, userId]
    });
    return result.rows.length > 0;
}

async function createVolunteerResponse(opportunityId, userId, message) {
    return db.execute({
        sql: `INSERT INTO volunteer_responses (opportunity_id, user_id, message, created_at) VALUES (?, ?, ?, ?)
              ON CONFLICT(opportunity_id, user_id) DO NOTHING`,
        args: [opportunityId, userId, message || null, Date.now()]
    });
}

async function getVolunteerResponses(opportunityId) {
    const result = await db.execute({
        sql: `SELECT volunteer_responses.*, users.username, users.name, users.photo_url
              FROM volunteer_responses JOIN users ON users.id = volunteer_responses.user_id
              WHERE volunteer_responses.opportunity_id = ?
              ORDER BY volunteer_responses.created_at ASC`,
        args: [opportunityId]
    });
    return result.rows;
}

// ---------- Achievements ----------
const MAX_ACHIEVEMENTS_PER_USER = 4;

async function getAchievementsByUserId(userId) {
    const result = await db.execute({
        sql: `SELECT * FROM achievements WHERE user_id = ? ORDER BY created_at ASC`,
        args: [userId]
    });
    return result.rows;
}

async function countAchievements(userId) {
    const result = await db.execute({
        sql: `SELECT COUNT(*) as count FROM achievements WHERE user_id = ?`,
        args: [userId]
    });
    return result.rows[0].count;
}

async function createAchievement(userId, { title, imageUrl, description, achievedDate }) {
    const result = await db.execute({
        sql: `INSERT INTO achievements (user_id, title, image_url, description, achieved_date, created_at)
              VALUES (?, ?, ?, ?, ?, ?)`,
        args: [userId, title, imageUrl, description || null, achievedDate || null, Date.now()]
    });
    return Number(result.lastInsertRowid);
}

async function getAchievementById(id) {
    const result = await db.execute({ sql: 'SELECT * FROM achievements WHERE id = ?', args: [id] });
    return result.rows[0] || null;
}

async function deleteAchievement(id, userId) {
    // Scoped to userId so someone can't delete another user's achievement by guessing IDs.
    const result = await db.execute({
        sql: 'DELETE FROM achievements WHERE id = ? AND user_id = ?',
        args: [id, userId]
    });
    return result.rowsAffected > 0;
}

// ---------- Communities ----------
async function createCommunity(creatorId, { name, description, category, imageUrl }) {
    const now = Date.now();
    const result = await db.execute({
        sql: `INSERT INTO communities (name, description, category, creator_id, created_at, image_url) VALUES (?, ?, ?, ?, ?, ?)`,
        args: [name, description || null, category || 'Boshqa', creatorId, now, imageUrl || null]
    });
    const communityId = Number(result.lastInsertRowid);
    // Creator automatically joins their own community
    await db.execute({
        sql: `INSERT INTO community_members (community_id, user_id, joined_at) VALUES (?, ?, ?)`,
        args: [communityId, creatorId, now]
    });
    return communityId;
}

async function updateCommunityImage(communityId, imageUrl) {
    return db.execute({
        sql: 'UPDATE communities SET image_url = ? WHERE id = ?',
        args: [imageUrl, communityId]
    });
}

async function getCommunityById(id) {
    const result = await db.execute({
        sql: `SELECT communities.*, users.username AS creator_username
              FROM communities JOIN users ON users.id = communities.creator_id
              WHERE communities.id = ?`,
        args: [id]
    });
    return result.rows[0] || null;
}

async function getShowcaseCommunities(limit) {
    const result = await db.execute({
        sql: `SELECT c.id, c.name, c.description, c.category, c.image_url,
                     (SELECT COUNT(*) FROM community_members WHERE community_id = c.id) AS member_count
              FROM communities c
              ORDER BY member_count DESC, c.created_at DESC
              LIMIT ?`,
        args: [limit]
    });
    return result.rows;
}

async function getShowcaseProfiles(limit) {
    const result = await db.execute({
        sql: `SELECT name, bio, interests, photo_url, region FROM users
              WHERE showcase_public = 1 AND photo_url IS NOT NULL AND (is_blocked IS NULL OR is_blocked = 0)
              ORDER BY RANDOM()
              LIMIT ?`,
        args: [limit]
    });
    return result.rows;
}

async function listCommunities(category) {
    const sql = category
        ? `SELECT c.*, users.username AS creator_username,
                  (SELECT COUNT(*) FROM community_members WHERE community_id = c.id) AS member_count
           FROM communities c JOIN users ON users.id = c.creator_id
           WHERE c.category = ? ORDER BY c.created_at DESC`
        : `SELECT c.*, users.username AS creator_username,
                  (SELECT COUNT(*) FROM community_members WHERE community_id = c.id) AS member_count
           FROM communities c JOIN users ON users.id = c.creator_id
           ORDER BY c.created_at DESC`;
    const result = await db.execute(category ? { sql, args: [category] } : sql);
    return result.rows;
}

async function joinCommunity(communityId, userId) {
    return db.execute({
        sql: `INSERT OR IGNORE INTO community_members (community_id, user_id, joined_at) VALUES (?, ?, ?)`,
        args: [communityId, userId, Date.now()]
    });
}

async function leaveCommunity(communityId, userId) {
    return db.execute({
        sql: `DELETE FROM community_members WHERE community_id = ? AND user_id = ?`,
        args: [communityId, userId]
    });
}

async function removeCommunityMember(communityId, userId) {
    return db.execute({
        sql: `DELETE FROM community_members WHERE community_id = ? AND user_id = ?`,
        args: [communityId, userId]
    });
}

async function isCommunityMember(communityId, userId) {
    const result = await db.execute({
        sql: `SELECT 1 FROM community_members WHERE community_id = ? AND user_id = ?`,
        args: [communityId, userId]
    });
    return result.rows.length > 0;
}

async function getMemberRole(communityId, userId) {
    const result = await db.execute({
        sql: `SELECT role FROM community_members WHERE community_id = ? AND user_id = ?`,
        args: [communityId, userId]
    });
    return result.rows[0] ? result.rows[0].role : null;
}

async function isCommunityAdminOrCreator(communityId, userId, creatorId) {
    if (Number(userId) === Number(creatorId)) return true;
    const role = await getMemberRole(communityId, userId);
    return role === 'admin';
}

async function setMemberRole(communityId, userId, role) {
    const result = await db.execute({
        sql: `UPDATE community_members SET role = ? WHERE community_id = ? AND user_id = ?`,
        args: [role, communityId, userId]
    });
    return result.rowsAffected > 0;
}

async function getCommunityMembers(communityId) {
    const result = await db.execute({
        sql: `SELECT users.id, users.username, users.name, users.photo_url, community_members.role
              FROM community_members
              JOIN users ON users.id = community_members.user_id
              WHERE community_members.community_id = ?
              ORDER BY community_members.joined_at ASC`,
        args: [communityId]
    });
    return result.rows;
}

async function saveCommunityMessage(communityId, senderId, content, replyToId) {
    const createdAt = Date.now();
    const result = await db.execute({
        sql: `INSERT INTO community_messages (community_id, sender_id, content, created_at, reply_to_id) VALUES (?, ?, ?, ?, ?)`,
        args: [communityId, senderId, content, createdAt, replyToId || null]
    });
    return { id: Number(result.lastInsertRowid), createdAt };
}

async function getCommunityMessageById(id) {
    const result = await db.execute({
        sql: `SELECT community_messages.*, users.username, users.name
              FROM community_messages JOIN users ON users.id = community_messages.sender_id
              WHERE community_messages.id = ?`,
        args: [id]
    });
    return result.rows[0] || null;
}

// Sender can delete their own; a community admin/creator can delete anyone's
// (moderation). Soft delete, same reasoning as deleteMessage above.
async function deleteCommunityMessage(id, requesterId, canModerate) {
    const sql = canModerate
        ? `UPDATE community_messages SET is_deleted = 1, content = '' WHERE id = ?`
        : `UPDATE community_messages SET is_deleted = 1, content = '' WHERE id = ? AND sender_id = ?`;
    const args = canModerate ? [id] : [id, requesterId];
    const result = await db.execute({ sql, args });
    return result.rowsAffected > 0;
}

// Deleting a community is real (not soft) — it's a rare, deliberate action
// by the creator, so we also clean up its members and message history
// rather than leaving orphaned rows behind.
async function deleteCommunityCascade(communityId) {
    await db.execute({ sql: 'DELETE FROM community_messages WHERE community_id = ?', args: [communityId] });
    await db.execute({ sql: 'DELETE FROM community_members WHERE community_id = ?', args: [communityId] });
    await db.execute({ sql: 'DELETE FROM communities WHERE id = ?', args: [communityId] });
}

async function getCommunityMessages(communityId, limit = 100) {
    // The NEWEST `limit` messages, returned oldest-first for display. (Previously
    // this took the oldest ones, so busy communities stopped showing new messages.)
    const result = await db.execute({
        sql: `SELECT * FROM (
                  SELECT
                      m.*, users.username, users.name, users.photo_url,
                      reply.content AS reply_content,
                      reply_user.username AS reply_username,
                      reply_user.name AS reply_name
                  FROM community_messages m
                  JOIN users ON users.id = m.sender_id
                  LEFT JOIN community_messages reply ON reply.id = m.reply_to_id
                  LEFT JOIN users reply_user ON reply_user.id = reply.sender_id
                  WHERE m.community_id = ?
                  ORDER BY m.created_at DESC, m.id DESC
                  LIMIT ?
              ) ORDER BY created_at ASC, id ASC`,
        args: [communityId, limit]
    });
    return result.rows;
}


// ---------- Founders ----------
const FOUNDER_ADMIN_USERNAME = (process.env.FOUNDER_ADMIN_USERNAME || '').trim().toLowerCase();

function isFounderAdmin(req) {
    return !!(req.session && req.session.userId && FOUNDER_ADMIN_USERNAME &&
        String(req.session.username || '').toLowerCase() === FOUNDER_ADMIN_USERNAME);
}

function requireFounderAdmin(req, res) {
    if (!req.session || !req.session.userId) {
        res.status(401).json({ error: 'Kirish talab qilinadi' });
        return false;
    }
    if (!FOUNDER_ADMIN_USERNAME) {
        res.status(503).json({ error: 'Founder boshqaruv akkaunti hali sozlanmagan' });
        return false;
    }
    if (!isFounderAdmin(req)) {
        res.status(403).json({ error: 'Bu bo‘lim faqat founder uchun' });
        return false;
    }
    return true;
}

async function getFounders() {
    const result = await db.execute(
        'SELECT id, name, position, description, photo_url, sort_order, instagram_url, telegram_url, linkedin_url FROM founders ORDER BY sort_order ASC, created_at ASC'
    );
    return result.rows;
}

async function getFounderById(id) {
    const result = await db.execute({
        sql: 'SELECT * FROM founders WHERE id = ?',
        args: [id]
    });
    return result.rows[0] || null;
}

async function createFounder({ name, position, description, photoUrl, sortOrder, instagramUrl, telegramUrl, linkedinUrl }) {
    const result = await db.execute({
        sql: 'INSERT INTO founders (name, position, description, photo_url, sort_order, instagram_url, telegram_url, linkedin_url, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
        args: [name, position, description, photoUrl, sortOrder, instagramUrl || null, telegramUrl || null, linkedinUrl || null, Date.now()]
    });
    return Number(result.lastInsertRowid);
}

async function updateFounder(id, { name, position, description, photoUrl, sortOrder, instagramUrl, telegramUrl, linkedinUrl }) {
    if (photoUrl) {
        return db.execute({
            sql: 'UPDATE founders SET name = ?, position = ?, description = ?, photo_url = ?, sort_order = ?, instagram_url = ?, telegram_url = ?, linkedin_url = ? WHERE id = ?',
            args: [name, position, description, photoUrl, sortOrder, instagramUrl || null, telegramUrl || null, linkedinUrl || null, id]
        });
    }
    return db.execute({
        sql: 'UPDATE founders SET name = ?, position = ?, description = ?, sort_order = ?, instagram_url = ?, telegram_url = ?, linkedin_url = ? WHERE id = ?',
        args: [name, position, description, sortOrder, instagramUrl || null, telegramUrl || null, linkedinUrl || null, id]
    });
}

async function deleteFounder(id) {
    return db.execute({ sql: 'DELETE FROM founders WHERE id = ?', args: [id] });
}

// ---------- Custom session store backed by Turso ----------
// express-session expects a store with get/set/destroy (callback-style).
const Store = session.Store;
class TursoStore extends Store {
    // sid -> time of the last database write for that session (see touch())
    _lastTouch = new Map();

    get(sid, callback) {
        db.execute({ sql: 'SELECT sess, expires FROM sessions WHERE sid = ?', args: [sid] })
            .then(result => {
                const row = result.rows[0];
                if (!row) return callback(null, null);
                if (row.expires < Date.now()) {
                    return this.destroy(sid, () => callback(null, null));
                }
                callback(null, JSON.parse(row.sess));
            })
            .catch(err => callback(err));
    }

    set(sid, sessionData, callback) {
        this._lastTouch.set(sid, Date.now());
        const expires = Date.now() + (sessionData.cookie.maxAge || 30 * 24 * 60 * 60 * 1000);
        const sess = JSON.stringify(sessionData);
        db.execute({
            sql: `INSERT INTO sessions (sid, sess, expires, user_id) VALUES (?, ?, ?, ?)
                  ON CONFLICT(sid) DO UPDATE SET sess = excluded.sess, expires = excluded.expires, user_id = excluded.user_id`,
            args: [sid, sess, expires, sessionData.userId || null]
        })
            .catch(() => {
                // Safety net: if the user_id column is somehow missing, never let that break logins.
                return db.execute({
                    sql: `INSERT INTO sessions (sid, sess, expires) VALUES (?, ?, ?)
                          ON CONFLICT(sid) DO UPDATE SET sess = excluded.sess, expires = excluded.expires`,
                    args: [sid, sess, expires]
                });
            })
            .then(() => callback && callback(null))
            .catch(err => callback && callback(err));
    }

    destroy(sid, callback) {
        this._lastTouch.delete(sid);
        db.execute({ sql: 'DELETE FROM sessions WHERE sid = ?', args: [sid] })
            .then(() => callback && callback(null))
            .catch(err => callback && callback(err));
    }

    // "rolling" sessions call touch() on every request. Writing to Turso each time made every page, image and script
    // request cost a database write. The expiry is 30 days, so refreshing it at most once per 30 minutes is plenty.
    touch(sid, sessionData, callback) {
        const last = this._lastTouch.get(sid) || 0;
        if (Date.now() - last < 30 * 60 * 1000) return callback && callback(null);
        if (this._lastTouch.size > 5000) {
            for (const key of [...this._lastTouch.keys()].slice(0, 1000)) this._lastTouch.delete(key);
        }
        this.set(sid, sessionData, callback);
    }
}

// Cheap liveness check for an uptime pinger (see README note on Render's free tier).
// Placed before the session/body middleware so it never touches the database.
app.get('/healthz', (req, res) => {
    res.set('Cache-Control', 'no-store').type('text/plain').send('ok');
});

// Basic hardening headers on every response.
app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    if (process.env.NODE_ENV === 'production') {
        res.setHeader('Strict-Transport-Security', 'max-age=15552000');
    }
    next();
});

// Session middleware — created once, shared by both Express and Socket.IO below
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
// If a secret is not set in the environment, use a random one for this run
// instead of a default that is visible in the source code. Set these on the host
// so logins/links survive restarts.
function secretFromEnv(name) {
    if (process.env[name]) return process.env[name];
    console.warn(`WARNING: ${name} is not set — using a temporary random value. Set it in the host's environment variables.`);
    return crypto.randomBytes(32).toString('hex');
}
const sessionMiddleware = session({
    // If this is not set on the host, every restart or deploy signs everybody out (the temporary secret changes).
    secret: secretFromEnv('SESSION_SECRET'),
    resave: false,
    saveUninitialized: false,
    rolling: true, // refresh the 30-day expiry on every request, so an
                    // active user is never logged out — only someone who
                    // stops visiting for 30 straight days is signed out.
    store: new TursoStore(),
    // 30 days — keeps people logged in across visits ("remember this device")
    // instead of the previous 24h, which was forcing a fresh login every day
    // even though the auto-redirect-if-logged-in logic on GET / was already
    // working correctly the whole time.
    cookie: {
        maxAge: 30 * 24 * 60 * 60 * 1000,
        httpOnly: true,
        sameSite: 'lax',
        secure: process.env.NODE_ENV === 'production'
    }
});
// NOTE: app.use(sessionMiddleware) is registered AFTER express.static below, so static files never hit the session store.
// { index: false } is essential here: without it, express.static silently
// serves the literal index.html file for any GET / request *before* our own
// app.get('/', ...) route below ever runs — which was the actual reason a
// logged-in visitor landing on "/" always saw the logged-out page instead of
// being redirected to /home. The route below is what does that redirect;
// this line is what lets it actually run.
// The whole project folder is served as static files, so source code, config
// and database files must be blocked explicitly or anyone could download them.
app.use((req, res, next) => {
    let p;
    try { p = decodeURIComponent(req.path).toLowerCase(); } catch (e) { return res.status(400).send('Bad request'); }
    const blocked =
        /(^|\/)\.(?!well-known(\/|$))/.test(p) ||                      // .env, .git, .github, any dotfile (but /.well-known/ is public by design)
        /^\/(server\.js|package(-lock)?\.json|node_modules(\/|$)|lib(\/|$))/.test(p) ||
        /\.(sqlite3?|db|env|log|md)$/.test(p);
    if (blocked) return res.status(404).sendFile(path.join(__dirname, '404.html'));
    // The raw template files must not become duplicate, JavaScript-only copies of the SEO pages.
    if (p === '/birmillaters.html' || p === '/birmillater-detail.html') return res.redirect(301, '/birmillaters');
    next();
});
app.use(express.static(path.join(__dirname), {
    index: false,
    // Cache rules so browsers and Cloudflare don't re-ask the server for the same files:
    //  - images/icons/fonts rarely change -> 30 days
    //  - css/js change when we deploy (filenames aren't versioned) -> always revalidate (cheap 304 if unchanged),
    //    otherwise Safari keeps serving the old file for an hour after a deploy
    //  - html, service worker, manifest, i18n -> always revalidate so updates show immediately
    setHeaders: (res, filePath) => {
        const f = filePath.toLowerCase();
        if (/\.(png|jpe?g|svg|webp|gif|ico|woff2?|ttf)$/.test(f)) {
            res.setHeader('Cache-Control', 'public, max-age=2592000');
        } else if (/\.(css|js)$/.test(f) && !/[\\/]sw\.js$/.test(f)) {
            res.setHeader('Cache-Control', 'no-cache');
        } else {
            res.setHeader('Cache-Control', 'no-cache');
        }
    }
}));
app.use(sessionMiddleware);

// ---------- Language preference (uz / qq / ru / en) ----------
// Pages are static HTML served via res.sendFile — there's no template engine
// to inject translated strings into, so the actual text-swapping happens
// client-side (theme.js fetches /i18n/<lang>.json and rewrites every
// [data-i18n] element). Keeping the preference itself server-aware is still
// worth it: it's what lets a Telegram notification or an email eventually go
// out in the right language instead of always Uzbek, and it means a logged-in
// user's choice can later be saved to their account instead of just this
// browser's cookie. For now it just round-trips the cookie the client sets.
const SUPPORTED_LANGS = ['uz', 'qq', 'ru', 'en'];
function parseLangCookie(req) {
    const header = req.headers.cookie || '';
    const match = header.split(';').map(s => s.trim()).find(s => s.startsWith('bm_lang='));
    const value = match ? decodeURIComponent(match.split('=')[1] || '') : '';
    return SUPPORTED_LANGS.includes(value) ? value : 'uz';
}
app.use((req, res, next) => {
    req.lang = parseLangCookie(req);
    next();
});
app.get('/api/lang', (req, res) => {
    res.json({ lang: req.lang, supported: SUPPORTED_LANGS });
});
app.post('/api/lang', express.json(), (req, res) => {
    const lang = SUPPORTED_LANGS.includes(req.body && req.body.lang) ? req.body.lang : null;
    if (!lang) return res.status(400).json({ error: 'unsupported language' });
    res.cookie('bm_lang', lang, {
        maxAge: 365 * 24 * 60 * 60 * 1000,
        httpOnly: false, // theme.js needs to read this directly too
        sameSite: 'lax',
        secure: process.env.NODE_ENV === 'production'
    });
    // Logged-in users get it remembered on their account too, so the choice
    // follows them to a new device instead of being stuck per-browser.
    if (req.session && req.session.userId) {
        db.execute({ sql: 'UPDATE users SET lang = ? WHERE id = ?', args: [lang, req.session.userId] }).catch(() => {});
    }
    res.json({ lang });
});

// ---------- Helper: render pages ----------
// ---------- "Continue with Google / Apple" ----------
// Buttons only appear when the provider's credentials are set in the environment:
//   Google: GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET
//   Apple : APPLE_CLIENT_ID (Services ID), APPLE_TEAM_ID, APPLE_KEY_ID, APPLE_PRIVATE_KEY (contents of the .p8 file)
// Redirect addresses to register with the providers:
//   https://birmillat.uz/auth/google/callback   and   https://birmillat.uz/auth/apple/callback
const GOOGLE_CLIENT_ID = (process.env.GOOGLE_CLIENT_ID || '').trim();
const GOOGLE_CLIENT_SECRET = (process.env.GOOGLE_CLIENT_SECRET || '').trim();
const APPLE_CLIENT_ID = (process.env.APPLE_CLIENT_ID || '').trim();
const APPLE_TEAM_ID = (process.env.APPLE_TEAM_ID || '').trim();
const APPLE_KEY_ID = (process.env.APPLE_KEY_ID || '').trim();
const APPLE_PRIVATE_KEY = (process.env.APPLE_PRIVATE_KEY || '').replace(/\\n/g, '\n').trim();
const GOOGLE_ENABLED = !!(GOOGLE_CLIENT_ID && GOOGLE_CLIENT_SECRET);
const APPLE_ENABLED = !!(APPLE_CLIENT_ID && APPLE_TEAM_ID && APPLE_KEY_ID && APPLE_PRIVATE_KEY);
const OAUTH_STATE_SECRET = secretFromEnv('SESSION_SECRET');

const b64urlEncode = (buf) => Buffer.from(buf).toString('base64url');
const b64urlJson = (obj) => b64urlEncode(JSON.stringify(obj));
function jwtPayload(token) {
    const parts = String(token || '').split('.');
    if (parts.length !== 3) throw new Error('Bad token');
    return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
}

// "state" ties the sign-in to the browser that started it (a signed value + a short-lived cookie),
// so a forged callback cannot log someone into an attacker's account. It does not rely on the
// session cookie, because Apple posts back from another site.
function makeOAuthState(provider, next) {
    const nonce = crypto.randomBytes(16).toString('hex');
    const body = b64urlJson({ n: nonce, t: Date.now(), p: provider, next: safeNextPath(next) });
    const sig = crypto.createHmac('sha256', OAUTH_STATE_SECRET).update(body).digest('base64url');
    return { state: `${body}.${sig}`, nonce };
}
function readOAuthState(state, provider, cookieNonce) {
    const [body, sig] = String(state || '').split('.');
    if (!body || !sig) return null;
    const expected = crypto.createHmac('sha256', OAUTH_STATE_SECRET).update(body).digest();
    let given;
    try { given = Buffer.from(sig, 'base64url'); } catch (e) { return null; }
    if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;
    let data;
    try { data = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch (e) { return null; }
    if (data.p !== provider || !cookieNonce || data.n !== cookieNonce) return null;
    if (!data.t || Date.now() - data.t > 10 * 60 * 1000) return null;
    return { next: safeNextPath(data.next) };
}
function setOAuthCookie(res, nonce) {
    res.cookie('bm_oauth', nonce, {
        maxAge: 10 * 60 * 1000, httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'lax'   // Apple's callback is a cross-site POST
    });
}
function readCookie(req, name) {
    const m = String(req.headers.cookie || '').match(new RegExp('(?:^|; )' + name + '=([^;]*)'));
    return m ? decodeURIComponent(m[1]) : null;
}

// Picks a free username from the person's name / email, e.g. "aziz", then "aziz4821".
async function pickUsername(preferred) {
    let base = String(preferred || '').toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 16);
    if (base.length < 3) base = 'user' + base;
    let candidate = base;
    for (let i = 0; i < 25; i++) {
        if (!(await getUserCaseInsensitive(candidate))) return candidate;
        candidate = base + String(Math.floor(1000 + Math.random() * 9000));
    }
    return base + crypto.randomBytes(3).toString('hex');
}

// Finds the account for a verified provider identity, links it by email, or creates a new one.
async function findOrCreateSocialUser(provider, profile) {
    const idCol = provider === 'google' ? 'google_id' : 'apple_id';
    const byId = await db.execute({ sql: `SELECT * FROM users WHERE ${idCol} = ? LIMIT 1`, args: [profile.sub] });
    if (byId.rows[0]) return byId.rows[0];

    const email = profile.email ? String(profile.email).toLowerCase() : null;
    if (email && profile.emailVerified) {
        const existing = await getUserByEmail(email);
        if (existing) {
            // The provider has confirmed this email belongs to the person, so it is safe to link.
            await db.execute({ sql: `UPDATE users SET ${idCol} = ?, is_verified = 1 WHERE id = ?`, args: [profile.sub, existing.id] });
            if (!existing.photo_url && profile.picture) await db.execute({ sql: 'UPDATE users SET photo_url = ? WHERE id = ?', args: [profile.picture, existing.id] });
            return (await db.execute({ sql: 'SELECT * FROM users WHERE id = ?', args: [existing.id] })).rows[0];
        }
    }

    const username = await pickUsername((email || '').split('@')[0] || String(profile.name || '').split(' ')[0]);
    const unusablePassword = await bcrypt.hash(crypto.randomBytes(32).toString('hex'), 10);   // they sign in through the provider
    const id = await createUser(username, email && profile.emailVerified ? email : null, null, unusablePassword, 1);
    await db.execute({
        sql: `UPDATE users SET ${idCol} = ?, name = ?, photo_url = ? WHERE id = ?`,
        args: [profile.sub, (profile.name || username).slice(0, 60), profile.picture || null, id]
    });
    return (await db.execute({ sql: 'SELECT * FROM users WHERE id = ?', args: [id] })).rows[0];
}

async function finishSocialLogin(req, res, user, next) {
    if (user.is_blocked) {
        return res.send(renderLoginPage('🚫 Hisobingiz bloklangan. Savollar bo‘yicha <a href="/support">shu yerdan</a> murojaat qiling.', true, next));
    }
    await establishSession(req, user);
    if (user.lang && SUPPORTED_LANGS.includes(user.lang)) {
        res.cookie('bm_lang', user.lang, {
            maxAge: 365 * 24 * 60 * 60 * 1000, httpOnly: false, sameSite: 'lax',
            secure: process.env.NODE_ENV === 'production'
        });
    }
    res.clearCookie('bm_oauth');
    res.redirect(next);
}
const socialFail = (res) => res.send(renderLoginPage("Kirish amalga oshmadi. Qaytadan urinib ko'ring yoki email bilan kiring.", true));

// ---- Google ----
app.get('/auth/google', (req, res) => {
    if (!GOOGLE_ENABLED) return res.redirect('/login');
    const { state, nonce } = makeOAuthState('google', req.query.next);
    setOAuthCookie(res, nonce);
    const params = new URLSearchParams({
        client_id: GOOGLE_CLIENT_ID, redirect_uri: `${SITE_URL}/auth/google/callback`, response_type: 'code',
        scope: 'openid email profile', state, prompt: 'select_account'
    });
    res.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params}`);
});
app.get('/auth/google/callback', async (req, res) => {
    try {
        if (!GOOGLE_ENABLED) return res.redirect('/login');
        const st = readOAuthState(req.query.state, 'google', readCookie(req, 'bm_oauth'));
        if (!st || !req.query.code) return socialFail(res);
        const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({
                code: String(req.query.code), client_id: GOOGLE_CLIENT_ID, client_secret: GOOGLE_CLIENT_SECRET,
                redirect_uri: `${SITE_URL}/auth/google/callback`, grant_type: 'authorization_code'
            })
        });
        const tokens = await tokenRes.json();
        if (!tokenRes.ok || !tokens.id_token) return socialFail(res);
        // The token came straight from Google over TLS; still confirm it is meant for this app.
        const g = jwtPayload(tokens.id_token);
        const okIssuer = g.iss === 'https://accounts.google.com' || g.iss === 'accounts.google.com';
        if (!okIssuer || g.aud !== GOOGLE_CLIENT_ID || !g.sub || g.exp * 1000 < Date.now()) return socialFail(res);
        const user = await findOrCreateSocialUser('google', {
            sub: g.sub, email: g.email, emailVerified: g.email_verified === true || g.email_verified === 'true',
            name: g.name, picture: g.picture
        });
        await finishSocialLogin(req, res, user, st.next);
    } catch (err) {
        console.error('Google sign-in error:', err);
        socialFail(res);
    }
});

// ---- Apple ----
function appleClientSecret() {
    const now = Math.floor(Date.now() / 1000);
    const unsigned = `${b64urlJson({ alg: 'ES256', kid: APPLE_KEY_ID })}.${b64urlJson({
        iss: APPLE_TEAM_ID, iat: now, exp: now + 300, aud: 'https://appleid.apple.com', sub: APPLE_CLIENT_ID
    })}`;
    const sig = crypto.sign('sha256', Buffer.from(unsigned), { key: APPLE_PRIVATE_KEY, dsaEncoding: 'ieee-p1363' });
    return `${unsigned}.${b64urlEncode(sig)}`;
}
async function verifyAppleIdToken(idToken) {
    const [h, p, sig] = String(idToken).split('.');
    const header = JSON.parse(Buffer.from(h, 'base64url').toString('utf8'));
    const keys = await (await fetch('https://appleid.apple.com/auth/keys')).json();
    const jwk = (keys.keys || []).find(k => k.kid === header.kid);
    if (!jwk) throw new Error('Unknown Apple key');
    const ok = crypto.verify('RSA-SHA256', Buffer.from(`${h}.${p}`), crypto.createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(sig, 'base64url'));
    if (!ok) throw new Error('Bad Apple signature');
    const a = jwtPayload(idToken);
    if (a.iss !== 'https://appleid.apple.com' || a.aud !== APPLE_CLIENT_ID || !a.sub || a.exp * 1000 < Date.now()) throw new Error('Bad Apple token');
    return a;
}
app.get('/auth/apple', (req, res) => {
    if (!APPLE_ENABLED) return res.redirect('/login');
    const { state, nonce } = makeOAuthState('apple', req.query.next);
    setOAuthCookie(res, nonce);
    const params = new URLSearchParams({
        client_id: APPLE_CLIENT_ID, redirect_uri: `${SITE_URL}/auth/apple/callback`, response_type: 'code',
        response_mode: 'form_post', scope: 'name email', state
    });
    res.redirect(`https://appleid.apple.com/auth/authorize?${params}`);
});
app.post('/auth/apple/callback', async (req, res) => {
    try {
        if (!APPLE_ENABLED) return res.redirect('/login');
        const st = readOAuthState(req.body.state, 'apple', readCookie(req, 'bm_oauth'));
        if (!st || !req.body.code) return socialFail(res);
        const tokenRes = await fetch('https://appleid.apple.com/auth/token', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({
                code: String(req.body.code), client_id: APPLE_CLIENT_ID, client_secret: appleClientSecret(),
                redirect_uri: `${SITE_URL}/auth/apple/callback`, grant_type: 'authorization_code'
            })
        });
        const tokens = await tokenRes.json();
        if (!tokenRes.ok || !tokens.id_token) return socialFail(res);
        const a = await verifyAppleIdToken(tokens.id_token);
        // Apple sends the person's name only the very first time, as a JSON string in "user".
        let fullName = '';
        try {
            const u = req.body.user ? JSON.parse(req.body.user) : null;
            if (u && u.name) fullName = [u.name.firstName, u.name.lastName].filter(Boolean).join(' ');
        } catch (e) { /* optional */ }
        const user = await findOrCreateSocialUser('apple', {
            sub: a.sub, email: a.email, emailVerified: a.email_verified === true || a.email_verified === 'true',
            name: fullName, picture: null
        });
        await finishSocialLogin(req, res, user, st.next);
    } catch (err) {
        console.error('Apple sign-in error:', err);
        socialFail(res);
    }
});

// The BirMillat logo for the sign-in pages. The indigo parts follow the theme colour,
// so they stay visible on the dark background (a fixed #2D1B69 disappears there).
const AUTH_LOGO_SVG = `<svg width="140" height="40" viewBox="0 0 320 90" xmlns="http://www.w3.org/2000/svg" class="auth-logo" style="height:40px; width:auto;" role="img" aria-label="BirMillat">
          <g transform="translate(45,45)">
            <g transform="rotate(-18)"><ellipse class="lg-s" cx="-10" cy="0" rx="20" ry="36" fill="none" stroke="#2D1B69" stroke-width="10"/></g>
            <g transform="rotate(18)"><ellipse cx="10" cy="0" rx="20" ry="36" fill="none" stroke="#FF6B5B" stroke-width="10"/></g>
            <g transform="rotate(-18)"><path class="lg-s" d="M -30 0 A 20 36 0 0 1 11 0" fill="none" stroke="#2D1B69" stroke-width="10" stroke-linecap="round"/></g>
          </g>
          <text class="lg-t" x="95" y="53" font-size="34" font-weight="700" fill="#2D1B69" font-family="Sora, -apple-system, sans-serif">Bir<tspan fill="#FF6B5B">Millat</tspan></text>
        </svg>`;
const AUTH_LOGO_CSS = `.auth-logo .lg-s { stroke: var(--color-primary); } .auth-logo .lg-t { fill: var(--color-primary); }`;

// The two buttons shown on the login and register pages (empty until a provider is configured).
const TELEGRAM_ICON = `<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M11.944 0A12 12 0 0 0 0 12a12 12 0 0 0 12 12 12 12 0 0 0 12-12A12 12 0 0 0 12 0a12 12 0 0 0-.056 0zm4.962 7.224c.1-.002.321.023.465.14a.506.506 0 0 1 .171.325c.016.093.036.306.02.472-.18 1.898-.962 6.502-1.36 8.627-.168.9-.499 1.201-.82 1.23-.696.065-1.225-.46-1.9-.902-1.056-.693-1.653-1.124-2.678-1.8-1.185-.78-.417-1.21.258-1.91.177-.184 3.247-2.977 3.307-3.23.007-.032.014-.15-.056-.212s-.174-.041-.249-.024c-.106.024-1.793 1.14-5.061 3.345-.48.33-.913.49-1.302.48-.428-.008-1.252-.241-1.865-.44-.752-.245-1.349-.374-1.297-.789.027-.216.325-.437.893-.663 3.498-1.524 5.83-2.529 6.998-3.014 3.332-1.386 4.025-1.627 4.476-1.635z"/></svg>`;
const EMAIL_ICON = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/></svg>`;

// The sign-in / sign-up "choose how" block: Google first, then Telegram, Apple, and a button that reveals the email form.
function authChoicesHtml(next, isRegister) {
    const q = next && next !== '/home' ? `?next=${encodeURIComponent(next)}` : '';
    const emailLabel = isRegister ? 'Email yoki telefon orqali' : 'Email yoki parol bilan kirish';
    return `<div class="auth-choices">
            ${GOOGLE_ENABLED ? `<a class="social-btn primary" href="/auth/google${q}">${GOOGLE_ICON}<span>Google bilan davom etish</span></a>` : ''}
            ${TELEGRAM_BOT_TOKEN ? `<button type="button" class="social-btn tg" id="tgLoginBtn" data-next="${htmlEsc(next || '/home')}">${TELEGRAM_ICON}<span>Telegram orqali davom etish</span></button>` : ''}
            ${APPLE_ENABLED ? `<a class="social-btn" href="/auth/apple${q}">${APPLE_ICON}<span>Apple bilan davom etish</span></a>` : ''}
            <button type="button" class="social-btn ghost" id="emailToggle" aria-expanded="false">${EMAIL_ICON}<span>${emailLabel}</span></button>
        </div>
        <div class="tg-panel" id="tgPanel" aria-live="polite">
            <div class="tg-title">Telegram orqali tasdiqlash</div>
            <div class="tg-code" id="tgCode">··</div>
            <p class="tg-status" id="tgStatus">Tayyorlanmoqda...</p>
            <a class="tg-open disabled" id="tgOpen" href="#" target="_blank" rel="noopener">${TELEGRAM_ICON}<span>Telegramni ochish</span></a>
            <button type="button" class="tg-cancel" id="tgCancel">Bekor qilish</button>
        </div>
        ${isRegister ? `<p class="social-note">Davom etish orqali siz bizning <a href="/privacy" target="_blank">Maxfiylik siyosati</a>miz va foydalanish shartlarimizga rozilik bildirasiz.</p>` : ''}`;
}

function authChoicesScript() {
    return `
        (function () {
            var emailBtn = document.getElementById("emailToggle");
            var emailSec = document.getElementById("emailSection");
            if (emailBtn && emailSec) {
                if (emailSec.classList.contains("open")) emailBtn.setAttribute("aria-expanded", "true");
                emailBtn.addEventListener("click", function () {
                    var open = emailSec.classList.toggle("open");
                    emailBtn.setAttribute("aria-expanded", open ? "true" : "false");
                    if (open) { var f = emailSec.querySelector("input:not([type=hidden])"); if (f) setTimeout(function () { f.focus(); }, 60); }
                });
            }
            var tgBtn = document.getElementById("tgLoginBtn");
            if (!tgBtn) return;
            var panel = document.getElementById("tgPanel");
            var timer = null, token = null;
            function text(id, t) { var el = document.getElementById(id); if (el) el.textContent = t; }
            function stop() { if (timer) clearInterval(timer); timer = null; token = null; }
            document.getElementById("tgCancel").addEventListener("click", function () { stop(); panel.classList.remove("open"); });
            function poll() {
                if (!token) return;
                fetch("/auth/telegram/poll", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token: token }) })
                    .then(function (r) { return r.json(); })
                    .then(function (d) {
                        if (d.status === "approved") { stop(); text("tgStatus", "✅ Kirilmoqda..."); location.href = d.redirect || "/home"; }
                        else if (d.status === "awaiting_contact") text("tgStatus", "Telegramda telefon raqamingizni ulashing (pastdagi tugma).");
                        else if (d.status === "awaiting_match") text("tgStatus", "Telegramda shu raqamni tanlang: " + document.getElementById("tgCode").textContent);
                        else if (d.status === "denied") { stop(); text("tgStatus", "❌ So'rov bekor qilindi. Qaytadan urinib ko'ring."); }
                        else if (d.status === "expired") { stop(); text("tgStatus", "Muddat tugadi. Qaytadan urinib ko'ring."); }
                    })
                    .catch(function () {});
            }
            tgBtn.addEventListener("click", function () {
                stop();
                panel.classList.add("open");
                text("tgCode", "··"); text("tgStatus", "Tayyorlanmoqda...");
                var openLink = document.getElementById("tgOpen"); openLink.classList.add("disabled");
                fetch("/auth/telegram/start", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ next: tgBtn.getAttribute("data-next") || "/home" }) })
                    .then(function (r) { return r.json().then(function (d) { return { ok: r.ok, d: d }; }); })
                    .then(function (res) {
                        if (!res.ok) { text("tgStatus", res.d.error || "Xatolik. Qaytadan urinib ko'ring."); return; }
                        token = res.d.token;
                        text("tgCode", res.d.code);
                        openLink.href = res.d.deepLink; openLink.classList.remove("disabled");
                        text("tgStatus", "1) Telegramni oching va Start bosing.  2) Botda shu raqamni tanlang.");
                        try { window.open(res.d.deepLink, "_blank"); } catch (e) {}
                        timer = setInterval(poll, 2000);
                    })
                    .catch(function () { text("tgStatus", "Tarmoq xatosi. Qaytadan urinib ko'ring."); });
            });
        })();
    `;
}

const SOCIAL_CSS = `
        .social-sep { display: flex; align-items: center; gap: 0.8rem; margin: 1.1rem 0 0.9rem; color: var(--color-text-muted); font-size: 0.82rem; }
        .social-sep::before, .social-sep::after { content: ''; flex: 1; height: 1px; background: var(--color-border); }
        .social-btns { display: grid; gap: 0.6rem; }
        .social-btn { display: flex; align-items: center; justify-content: center; gap: 0.7rem; padding: 0.8rem 1rem; border-radius: 999px;
            border: 1.5px solid var(--color-border); background: var(--color-surface, #fff); color: var(--color-text); font: 600 0.95rem 'Inter', sans-serif;
            text-decoration: none; transition: border-color .15s ease, box-shadow .15s ease, transform .15s ease; }
        .social-btn:hover { border-color: var(--color-primary); box-shadow: 0 6px 18px rgba(45, 27, 105, .12); transform: translateY(-1px); }
        .social-btn:focus-visible { outline: 2px solid var(--color-accent); outline-offset: 2px; }
        .social-btn svg { width: 20px; height: 20px; flex: none; }
        .auth-card a.social-btn { color: var(--color-text); }
        .social-note { font-size: 0.76rem; color: var(--color-text-muted); line-height: 1.5; margin: 0.8rem 0 0; }
        .social-note a { color: var(--color-accent); font-weight: 600; }
        .auth-choices { display: grid; gap: 0.7rem; }
        button.social-btn { width: 100%; box-sizing: border-box; cursor: pointer; }
        .social-btn.primary { min-height: 54px; font-size: 1rem; border: 2px solid var(--color-primary); box-shadow: 0 6px 18px rgba(45, 27, 105, .10); }
        .social-btn.tg { background: #229ED9; border-color: #229ED9; color: #fff; }
        .social-btn.tg:hover { background: #1d8fc6; border-color: #1d8fc6; }
        .social-btn.ghost { background: transparent; color: var(--color-text-muted); }
        .email-section { display: none; margin-top: 1.1rem; text-align: left; }
        .email-section.open { display: block; }
        .tg-panel { display: none; margin-top: 1rem; padding: 1.1rem; border-radius: 18px; border: 1.5px solid #229ED9; background: color-mix(in srgb, #229ED9 9%, var(--color-surface)); text-align: center; }
        .tg-panel.open { display: block; }
        .tg-title { font-weight: 700; font-size: 0.9rem; color: var(--color-text-muted); }
        .tg-code { font: 800 3rem 'Sora', sans-serif; letter-spacing: 4px; margin: 0.2rem 0; color: var(--color-text); }
        .auth-card .tg-status { font-size: 0.86rem; line-height: 1.5; color: var(--color-text-muted); margin: 0 0 0.6rem; }
        .auth-card a.tg-open { display: flex; align-items: center; justify-content: center; gap: 0.6rem; min-height: 50px; border-radius: 999px; background: #229ED9; color: #fff; font-weight: 700; text-decoration: none; }
        .tg-open.disabled { opacity: .5; pointer-events: none; }
        .tg-open svg { width: 20px; height: 20px; }
        .tg-cancel { background: none; border: 0; color: var(--color-text-muted); margin-top: 0.7rem; cursor: pointer; font-size: 0.88rem; }`;
const GOOGLE_ICON = `<svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/><path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"/><path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"/><path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/></svg>`;
const APPLE_ICON = `<svg viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="M12.152 6.896c-.948 0-2.415-1.078-3.96-1.04-2.04.027-3.91 1.183-4.961 3.014-2.117 3.675-.546 9.103 1.519 12.09 1.013 1.454 2.208 3.09 3.792 3.039 1.52-.065 2.09-.987 3.935-.987 1.831 0 2.35.987 3.96.948 1.637-.026 2.676-1.48 3.676-2.948 1.156-1.688 1.636-3.325 1.662-3.415-.039-.013-3.182-1.221-3.22-4.857-.026-3.04 2.48-4.494 2.597-4.559-1.429-2.09-3.623-2.324-4.39-2.376-2-.156-3.675 1.09-4.61 1.09zM15.53 3.83c.843-1.012 1.4-2.427 1.245-3.83-1.207.052-2.662.805-3.532 1.818-.78.896-1.454 2.338-1.273 3.714 1.338.104 2.715-.688 3.559-1.701"/></svg>`;
function socialLoginHtml(next, isRegister) {
    if (!GOOGLE_ENABLED && !APPLE_ENABLED) return '';
    const q = next && next !== '/home' ? `?next=${encodeURIComponent(next)}` : '';
    return `<div class="social-sep"><span>yoki</span></div>
        <div class="social-btns">
            ${GOOGLE_ENABLED ? `<a class="social-btn" href="/auth/google${q}">${GOOGLE_ICON}<span>Google bilan davom etish</span></a>` : ''}
            ${APPLE_ENABLED ? `<a class="social-btn" href="/auth/apple${q}">${APPLE_ICON}<span>Apple bilan davom etish</span></a>` : ''}
        </div>
        ${isRegister ? `<p class="social-note">Davom etish orqali siz bizning <a href="/privacy" target="_blank">Maxfiylik siyosati</a>miz va foydalanish shartlarimizga rozilik bildirasiz.</p>` : ''}`;
}

function renderRegisterPage(message, isError = true) {
    const msgClass = isError ? 'error' : 'success';
    return `<!DOCTYPE html><html><head><script src="/theme.js"></script><title>Ro'yxatdan o'tish - BirMillat</title>
    <link rel="icon" type="image/png" href="/favicon.png">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Sora:wght@600;700;800&family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="/style.css">
    <link rel="stylesheet" href="/mobile.css" media="(max-width: 860px)">
    <style>
        .pw-field { position: relative; }
        .pw-field input { padding-right: 2.6rem !important; }
        .auth-card .pw-toggle {
            position: absolute; right: 0.4rem; top: 0.65rem;
            width: 2rem !important; height: 2rem;
            background: none !important; border: none; cursor: pointer; padding: 0.25rem !important;
            margin: 0 !important;
            color: var(--color-text-muted); display: flex; align-items: center; justify-content: center;
        }
        .auth-card .pw-toggle:hover { color: var(--color-text); background: none !important; }
        .field-error { color: var(--color-error); font-size: 0.8rem; text-align: left; margin: -0.3rem 0 0.6rem; min-height: 1em; }
        .auth-logo { height: 40px; margin-bottom: 1rem; } ${AUTH_LOGO_CSS}
        .field-hint { font-size: 0.78rem; color: var(--color-text-muted); text-align: left; margin: -0.3rem 0 0.6rem; }
        .consent-note { font-size: 0.78rem; color: var(--color-text-muted); text-align: left; line-height: 1.5; margin: 0.7rem 0 0; }
        .consent-note a { color: var(--color-accent); font-weight: 600; }
        ${SOCIAL_CSS}
    </style>
    </head>
    <body class="auth-shell">
    <div class="auth-card">
        ${AUTH_LOGO_SVG}
        <h2>Hisob yaratish</h2>
        ${message ? `<div class="message ${msgClass}">${message}</div>` : ''}
        ${authChoicesHtml('/home', true)}
        <div class="email-section${message ? ' open' : ''}" id="emailSection">
        <div class="register-form-wrap" id="registerFormWrap">
        <form method=post action=/register id="registerForm">
            <input type="hidden" name="regMethod" id="regMethodInput" value="email">

            <div class="mode-toggle" style="display:flex; gap:0.6rem; margin-bottom:0.8rem;">
                <button type="button" class="mode-btn active" data-method="email" id="methodEmailBtn" style="flex:1; padding:0.65rem; border-radius:var(--radius-sm); border:1.5px solid var(--color-primary); background:var(--auth-tint); color:var(--color-primary); font-weight:600; cursor:pointer;">Email</button>
                <button type="button" class="mode-btn" data-method="phone" id="methodPhoneBtn" style="flex:1; padding:0.65rem; border-radius:var(--radius-sm); border:1.5px solid var(--color-border); background:transparent; color:var(--color-text); font-weight:600; cursor:pointer;">Telefon</button>
            </div>

            <input type=email name=email id="emailInput" placeholder="Email manzilingiz" required>
            <input type=tel name=phone id="phoneInput" placeholder="+998 90 123 45 67" style="display:none;">
            <div class="field-hint" id="phoneHint" style="display:none;">Telefon raqamingizni Telegram bot orqali tasdiqlaysiz — SMS yubormaymiz.</div>

            <input name=username placeholder="Foydalanuvchi nomi" required>

            <div class="pw-field">
                <input type=password name=password id=password placeholder="Parol (kamida 8 belgi)" minlength=8 required>
                <button type="button" class="pw-toggle" data-target="password" aria-label="Parolni ko'rsatish">${eyeIconOpen()}</button>
            </div>

            <div class="pw-field">
                <input type=password name=confirmPassword id=confirmPassword placeholder="Parolni takrorlang" minlength=8 required>
                <button type="button" class="pw-toggle" data-target="confirmPassword" aria-label="Parolni ko'rsatish">${eyeIconOpen()}</button>
            </div>
            <div class="field-error" id="matchError"></div>

            <button type=submit>Ro'yxatdan o'tish</button>
            <p class="consent-note">Ro'yxatdan o'tish orqali siz bizning <a href="/privacy" target="_blank">Maxfiylik siyosati</a>miz va foydalanish shartlarimizga rozilik bildirasiz.</p>
        </form>
        </div>
        </div>
        <p>Hisobingiz bormi? <a href=/login>Kirish</a></p>
    </div>
    <script>${passwordToggleScript()}${authChoicesScript()}
        // Client-side confirm-password check (server also re-checks this)
        const form = document.getElementById('registerForm');
        const pw = document.getElementById('password');
        const confirmPw = document.getElementById('confirmPassword');
        const matchError = document.getElementById('matchError');
        form.addEventListener('submit', (e) => {
            if (pw.value !== confirmPw.value) {
                e.preventDefault();
                matchError.textContent = 'Parollar mos kelmadi';
            }
        });
        confirmPw.addEventListener('input', () => {
            matchError.textContent = (pw.value && confirmPw.value && pw.value !== confirmPw.value) ? 'Parollar mos kelmadi' : '';
        });

        // Email/phone method toggle
        const emailBtn = document.getElementById('methodEmailBtn');
        const phoneBtn = document.getElementById('methodPhoneBtn');
        const emailInput = document.getElementById('emailInput');
        const phoneInput = document.getElementById('phoneInput');
        const phoneHint = document.getElementById('phoneHint');
        const regMethodInput = document.getElementById('regMethodInput');

        function setRegMethod(method) {
            regMethodInput.value = method;
            const isPhone = method === 'phone';
            emailBtn.classList.toggle('active', !isPhone);
            phoneBtn.classList.toggle('active', isPhone);
            emailBtn.style.borderColor = isPhone ? 'var(--color-border)' : 'var(--color-primary)';
            emailBtn.style.background = isPhone ? 'transparent' : 'var(--auth-tint)';
            emailBtn.style.color = isPhone ? 'var(--color-text)' : 'var(--color-primary)';
            phoneBtn.style.borderColor = isPhone ? 'var(--color-primary)' : 'var(--color-border)';
            phoneBtn.style.background = isPhone ? 'var(--auth-tint)' : 'transparent';
            phoneBtn.style.color = isPhone ? 'var(--color-primary)' : 'var(--color-text)';

            emailInput.style.display = isPhone ? 'none' : 'block';
            emailInput.required = !isPhone;
            phoneInput.style.display = isPhone ? 'block' : 'none';
            phoneInput.required = isPhone;
            phoneHint.style.display = isPhone ? 'block' : 'none';
        }
        emailBtn.addEventListener('click', () => setRegMethod('email'));
        phoneBtn.addEventListener('click', () => setRegMethod('phone'));
    </script>
    </body></html>`;
}

function renderLoginPage(message, isError = true, next = '/home') {
    const msgClass = isError ? 'error' : 'success';
    const safeNext = safeNextPath(next);
    return `<!DOCTYPE html><html><head><script src="/theme.js"></script><title>Kirish - BirMillat</title>
    <link rel="icon" type="image/png" href="/favicon.png">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Sora:wght@600;700;800&family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="/style.css">
    <link rel="stylesheet" href="/mobile.css" media="(max-width: 860px)">
    <style>
        .pw-field { position: relative; }
        .pw-field input { padding-right: 2.6rem !important; }
        .auth-card .pw-toggle {
            position: absolute; right: 0.4rem; top: 0.65rem;
            width: 2rem !important; height: 2rem;
            background: none !important; border: none; cursor: pointer; padding: 0.25rem !important;
            margin: 0 !important;
            color: var(--color-text-muted); display: flex; align-items: center; justify-content: center;
        }
        .auth-card .pw-toggle:hover { color: var(--color-text); background: none !important; }
        .auth-logo { height: 40px; margin-bottom: 1rem; } ${AUTH_LOGO_CSS}
        ${SOCIAL_CSS}
    </style>
    </head>
    <body class="auth-shell"><div class="auth-card">
        ${AUTH_LOGO_SVG}
        <h2>Xush kelibsiz</h2>
        ${message ? `<div class="message ${msgClass}">${message}</div>` : ''}
        ${authChoicesHtml(safeNext, false)}
        <div class="email-section${message ? ' open' : ''}" id="emailSection">
        <form method=post action=/login>
            <input type=hidden name=next value="${htmlEsc(safeNext)}">
            <input name=identifier placeholder="Email, telefon yoki foydalanuvchi nomi" required>
            <div class="pw-field">
                <input type=password name=password id=password placeholder="Parol" required>
                <button type="button" class="pw-toggle" data-target="password" aria-label="Parolni ko'rsatish">${eyeIconOpen()}</button>
            </div>
            <button type=submit>Kirish</button>
        </form>
        <p><a href=/forgot-password style="font-size:0.85rem;">Parolni unutdingizmi?</a></p>
        </div>
        <p>Hisobingiz yo'q? <a href=/register>Ro'yxatdan o'tish</a></p>
    </div>
    <script>${passwordToggleScript()}${authChoicesScript()}</script>
    </body></html>`;
}

// ---------- Shared bits for password visibility toggle ----------
function eyeIconOpen() {
    return `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle></svg>`;
}

function eyeIconClosed() {
    return `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.94 10.94 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"></path><line x1="1" y1="1" x2="23" y2="23"></line></svg>`;
}

function passwordToggleScript() {
    // Toggles type=password/text on the matching input and swaps the icon.
    return `
        const eyeOpen = ${JSON.stringify(eyeIconOpen())};
        const eyeClosed = ${JSON.stringify(eyeIconClosed())};
        document.querySelectorAll('.pw-toggle').forEach(btn => {
            btn.addEventListener('click', () => {
                const input = document.getElementById(btn.getAttribute('data-target'));
                const showing = input.type === 'text';
                input.type = showing ? 'password' : 'text';
                btn.innerHTML = showing ? eyeOpen : eyeClosed;
            });
        });
    `;
}

// Routes
app.get('/', (req, res) => {
    if (req.session.userId) return res.redirect('/home');
    res.sendFile(path.join(__dirname, 'index.html'));
});

function safeNextPath(next) {
    // Only allow internal paths, never an absolute URL — prevents this becoming an open redirect.
    // Backslashes and control characters are rejected too: browsers read "/\evil.com" as "//evil.com".
    if (typeof next === 'string' && next.length <= 500 && next.startsWith('/') && !next.startsWith('//') &&
        !/[\\\u0000-\u001f\u007f]/.test(next)) {
        return next;
    }
    return '/home';
}

// Gives the visitor a brand-new session id at the moment they sign in. Without this, a session
// id planted before login would stay valid afterwards (session fixation).
function establishSession(req, user) {
    return new Promise((resolve, reject) => {
        req.session.regenerate((err) => {
            if (err) return reject(err);
            req.session.userId = user.id;
            req.session.username = user.username;
            req.session.save((saveErr) => (saveErr ? reject(saveErr) : resolve()));
        });
    });
}

app.get('/login', (req, res) => {
    const next = safeNextPath(req.query.next);
    if (req.session.userId) return res.redirect(next);
    res.send(renderLoginPage('', true, next));
});

// Compared against when the username does not exist, so "no such user" takes as long as "wrong password".
const DUMMY_PASSWORD_HASH = bcrypt.hashSync('birmillat-dummy-password', 10);
const LOGIN_FAIL_MSG = 'Login yoki parol noto‘g‘ri';
const LOGIN_LOCK_MSG = 'Juda ko‘p urinish. 15 daqiqadan so‘ng qayta urinib ko‘ring.';

app.post('/login', async (req, res) => {
    const { identifier, password, next } = req.body || {};
    const safeNext = safeNextPath(next);
    try {
        const clean = String(identifier || '').trim().slice(0, 254);
        const idKey = clean.toLowerCase();
        const ip = clientIp(req);
        const WINDOW = 15 * 60 * 1000;
        // Failed attempts are counted per account name AND per IP, so neither a slow
        // guess at one account nor a fast spray across many accounts goes unnoticed.
        if (rl.isBlocked('login-id', idKey, 8, WINDOW) || rl.isBlocked('login-ip', ip, 40, WINDOW)) {
            return res.status(429).send(renderLoginPage(LOGIN_LOCK_MSG, true, safeNext));
        }

        let user;
        if (clean.includes('@')) {
            user = await getUserByEmail(clean.toLowerCase());
        } else if (/^\+?\d{9,15}$/.test(normalizePhone(clean))) {
            user = await getUserByPhone(normalizePhone(clean));
        } else {
            user = await getUserCaseInsensitive(clean);
        }

        const hash = (user && typeof user.password === 'string' && user.password) ? user.password : DUMMY_PASSWORD_HASH;
        const match = typeof password === 'string' ? await bcrypt.compare(password, hash) : false;
        if (!user || !match) {
            rl.record('login-id', idKey, WINDOW);
            rl.record('login-ip', ip, WINDOW);
            // One message for both cases, so the form can't be used to find out which usernames exist.
            return res.send(renderLoginPage(LOGIN_FAIL_MSG, true, safeNext));
        }
        rl.reset('login-id', idKey);

        if (user.is_blocked) {
            return res.send(renderLoginPage('🚫 Hisobingiz bloklangan. Savollar bo‘yicha <a href="/support">shu yerdan</a> murojaat qiling.', true, safeNext));
        }

        if (!user.is_verified && user.email) {
            return res.redirect(`/verify?email=${encodeURIComponent(user.email)}`);
        }

        await establishSession(req, user);
        if (user.lang && SUPPORTED_LANGS.includes(user.lang)) {
            res.cookie('bm_lang', user.lang, {
                maxAge: 365 * 24 * 60 * 60 * 1000,
                httpOnly: false,
                sameSite: 'lax',
                secure: process.env.NODE_ENV === 'production'
            });
        }
        res.redirect(safeNext);
    } catch (err) {
        console.error('Login error:', err);
        res.send(renderLoginPage('Server xatosi, qaytadan urinib ko‘ring', true, safeNext));
    }
});

app.get('/register', (req, res) => {
    if (req.session.userId) return res.redirect('/home');
    res.send(renderRegisterPage(''));
});

function isValidEmail(email) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

// Strips a leading "@" (people type handles like Instagram/Telegram out of
// habit — "@fotimaizahro") and surrounding whitespace, so a forgivable typing
// habit doesn't get stored verbatim into the username itself. Everywhere
// else in the app already prepends "@" when *displaying* a username, so a
// stored "@fotimaizahro" was rendering as "@@fotimaizahro".
function normalizeUsername(raw) {
    return (raw || '').trim().replace(/^@+/, '');
}

// Only letters, numbers, and underscore — no "@", spaces, or other symbols
// can end up in a stored username at all going forward.
function isValidUsername(username) {
    return /^[a-zA-Z0-9_]{3,24}$/.test(username);
}

function normalizePhone(raw) {
    // Strip everything except digits and a leading +, so "+998 90 123-45-67"
    // and "998901234567" both normalize to the same stored value.
    const trimmed = (raw || '').trim();
    const digits = trimmed.replace(/[^\d+]/g, '');
    return digits;
}

function isValidPhone(phone) {
    // Loose check: optional leading +, 9-15 digits. Not strict Uzbek-only
    // validation on purpose — people may register from other countries too.
    return /^\+?\d{9,15}$/.test(phone);
}

app.post('/register', async (req, res) => {
    try {
        if (rl.hit('register-ip', clientIp(req), 30, 60 * 60 * 1000)) {
            return res.status(429).send(renderRegisterPage('Juda ko‘p urinish. Birozdan so‘ng qayta urinib ko‘ring.', true));
        }
        const { username, email, phone, password, confirmPassword, regMethod } = req.body;
        const cleanUsername = normalizeUsername(username);
        const method = regMethod === 'phone' ? 'phone' : 'email';

        if (!cleanUsername || !password) {
            return res.send(renderRegisterPage('Barcha maydonlarni to‘ldiring', true));
        }
        if (!isValidUsername(cleanUsername)) {
            return res.send(renderRegisterPage('Foydalanuvchi nomi faqat harflar, raqamlar va pastki chiziqdan iborat bo‘lishi kerak (3–24 belgi)', true));
        }
        if (password.length < 8) {
            return res.send(renderRegisterPage('Parol kamida 8 belgi bo‘lishi kerak', true));
        }
        if (password !== confirmPassword) {
            return res.send(renderRegisterPage('Parollar mos kelmadi', true));
        }

        let cleanIdentifier;
        if (method === 'email') {
            cleanIdentifier = (email || '').trim().toLowerCase();
            if (!cleanIdentifier) {
                return res.send(renderRegisterPage('Email manzilini kiriting', true));
            }
            if (!isValidEmail(cleanIdentifier)) {
                return res.send(renderRegisterPage('Email manzili noto‘g‘ri', true));
            }
        } else {
            cleanIdentifier = normalizePhone(phone);
            if (!cleanIdentifier) {
                return res.send(renderRegisterPage('Telefon raqamingizni kiriting', true));
            }
            if (!isValidPhone(cleanIdentifier)) {
                return res.send(renderRegisterPage('Telefon raqami noto‘g‘ri', true));
            }
        }

        if (await isUsernameTaken(cleanUsername, cleanIdentifier)) {
            return res.send(renderRegisterPage('Bunday foydalanuvchi nomi band', true));
        }

        // Nothing is written to the real `users` table yet. The account is only
        // created once the verification code is confirmed (see POST /verify /
        // the Telegram bot flow below). This is the guarantee: if anything goes
        // wrong here — a typo, a dropped connection, a "Server xatosi" — no row
        // exists under this username/email/phone, so nothing is left stuck or
        // unusable. Only a successful code confirmation ever creates the account.
        const existing = method === 'email' ? await getUserByEmail(cleanIdentifier) : await getUserByPhone(cleanIdentifier);
        if (existing) {
            return res.send(renderRegisterPage(
                method === 'email' ? 'Bu email allaqachon ro‘yxatdan o‘tgan' : 'Bu telefon raqami allaqachon ro‘yxatdan o‘tgan',
                true));
        }

        if (!(await codeSendAllowed(cleanIdentifier, 'register'))) {
            return res.send(renderRegisterPage('Bu manzilga yaqinda kod yuborilgan. Birozdan so‘ng qayta urinib ko‘ring.', true));
        }

        const hashed = await bcrypt.hash(password, 10);
        await createPendingRegistration(cleanIdentifier, cleanUsername, hashed, method);
        const code = await createVerificationCode(cleanIdentifier, 'register');

        if (method === 'email') {
            try {
                await sendEmail(cleanIdentifier, 'BirMillat — tasdiqlash kodi', verificationEmailHtml(code));
            } catch (emailErr) {
                console.error('Failed to send verification email during registration (pending registration still saved, resend available):', emailErr);
            }
            res.redirect(`/verify?identifier=${encodeURIComponent(cleanIdentifier)}&method=email`);
        } else {
            // No SMS is sent — the code is shown on-screen and the person pastes
            // it into the Telegram bot themselves to prove they control that chat.
            // The code is shown only to THIS browser session (see GET /verify), so someone who just
            // knows the phone number can't read it.
            req.session.pendingPhone = cleanIdentifier;
            res.redirect(`/verify?identifier=${encodeURIComponent(cleanIdentifier)}&method=phone`);
        }
    } catch (err) {
        console.error('Register error:', err);
        res.send(renderRegisterPage('Server xatosi, qaytadan urinib ko‘ring', true));
    }
});

function renderVerifyPage(identifier, method, message, isError = true, phoneCode = null) {
    const msgClass = isError ? 'error' : 'success';
    const isPhone = method === 'phone';
    return `<!DOCTYPE html><html><head><script src="/theme.js"></script><title>${isPhone ? 'Telefonni tasdiqlash' : 'Emailni tasdiqlash'} - BirMillat</title>
    <link rel="icon" type="image/png" href="/favicon.png">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Sora:wght@600;700;800&family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
    <link rel="stylesheet" href="/style.css">
    <link rel="stylesheet" href="/mobile.css" media="(max-width: 860px)">
    <style>
        .auth-logo { height: 40px; margin-bottom: 1rem; } ${AUTH_LOGO_CSS}
        .code-input {
            font-size: 1.6rem; letter-spacing: 6px; text-align: center;
            font-weight: 700; color: var(--color-primary);
        }
        .resend-link { font-size: 0.85rem; margin-top: 0.8rem; display: inline-block; }
        .phone-code-display {
            font-family: var(--font-display); font-weight: 700; font-size: 2.2rem;
            letter-spacing: 6px; color: var(--color-primary); background: var(--auth-tint);
            border-radius: var(--radius-sm); padding: 1rem; margin: 1rem 0;
        }
        .bot-link-btn {
            display: inline-flex; align-items: center; gap: 0.5rem; width: 100%;
            justify-content: center; background: #29A9EA; color: white; border: none;
            padding: 0.85rem; border-radius: var(--radius-sm); font-weight: 600;
            font-size: 0.95rem; text-decoration: none; margin-top: 0.6rem;
        }
        .waiting-status { font-size: 0.85rem; color: var(--color-text-muted); margin-top: 1rem; display: flex; align-items: center; justify-content: center; gap: 0.5rem; }
    </style>
    </head>
    <body class="auth-shell"><div class="auth-card">
        ${AUTH_LOGO_SVG}
        <h2>${isPhone ? 'Telefonni tasdiqlash' : 'Emailni tasdiqlash'}</h2>
        ${isPhone ? `
            <p style="color:var(--color-text-muted); font-size:0.9rem; margin-bottom:0.5rem;">
                Quyidagi kodni <strong>@BirMillat_support_bot</strong> ga Telegram orqali yuboring:
            </p>
            <div class="phone-code-display">${phoneCode || '------'}</div>
            <p style="color:var(--color-text-muted); font-size:0.82rem; margin-bottom:0.5rem;">
                Keyin bot raqamingizni ulashishni so‘raydi — tugmani bosing. Raqam shu sahifadagi ro‘yxatdan o‘tishda kiritilgan raqam bilan bir xil bo‘lishi kerak.
            </p>
            <a href="https://t.me/BirMillat_support_bot?text=${phoneCode || ''}" target="_blank" rel="noopener" class="bot-link-btn">
                <i class="fab fa-telegram"></i> Botni ochish
            </a>
            <div class="waiting-status" id="waitingStatus"><i class="fas fa-circle-notch fa-spin"></i> Tasdiqlanishini kutmoqda...</div>
            ${message ? `<div class="message ${msgClass}" style="margin-top:1rem;">${message}</div>` : ''}
            <form method=post action=/verify/resend style="margin-top:0.6rem;">
                <input type=hidden name=identifier value="${htmlEsc(identifier)}">
                <input type=hidden name=method value="phone">
                <button type=submit class="resend-link" style="background:none; border:none; color:var(--color-accent); cursor:pointer; width:auto; padding:0;">Yangi kod olish</button>
            </form>
        ` : `
            <p style="color:var(--color-text-muted); font-size:0.9rem; margin-bottom:1rem;">
                <strong>${htmlEsc(identifier)}</strong> manziliga 6 xonali kod yubordik.
            </p>
            ${message ? `<div class="message ${msgClass}">${message}</div>` : ''}
            <form method=post action=/verify id="verifyForm">
                <input type=hidden name=identifier value="${htmlEsc(identifier)}">
                <input type=hidden name=method value="email">
                <input name=code class="code-input" placeholder="000000" maxlength=6 inputmode="numeric" required>
                <button type=submit id="verifySubmitBtn">Tasdiqlash</button>
            </form>
            <form method=post action=/verify/resend>
                <input type=hidden name=identifier value="${htmlEsc(identifier)}">
                <input type=hidden name=method value="email">
                <button type=submit class="resend-link" style="background:none; border:none; color:var(--color-accent); cursor:pointer; width:auto; padding:0;">Kodni qayta yuborish</button>
            </form>
        `}
    </div>
    <script>
        const verifyForm = document.getElementById('verifyForm');
        if (verifyForm) {
            // Prevent double-tap/double-click from submitting the same code twice —
            // a slow connection plus an impatient second tap could otherwise fire
            // two account-creation attempts for the same pending registration.
            verifyForm.addEventListener('submit', function () {
                const btn = document.getElementById('verifySubmitBtn');
                btn.disabled = true;
                btn.textContent = 'Tekshirilmoqda...';
            });
        }

        ${isPhone ? `
        // Poll to detect once the Telegram bot confirms the code — the account
        // gets created server-side the moment that happens, so this just checks
        // whether it's ready yet and redirects to login once it is.
        (function poll() {
            fetch('/api/verify-check?identifier=${urlParamSafe(identifier)}&method=phone')
                .then(r => r.json())
                .then(data => {
                    if (data.verified) {
                        document.getElementById('waitingStatus').innerHTML = '<i class="fas fa-circle-check" style="color:var(--color-success);"></i> Tasdiqlandi! Yo\\'naltirilmoqda...';
                        setTimeout(() => { window.location.href = '/login'; }, 1200);
                    } else {
                        setTimeout(poll, 3000);
                    }
                })
                .catch(() => setTimeout(poll, 4000));
        })();
        ` : ''}
    </script>
    </body></html>`;
}

app.get('/verify', async (req, res) => {
    const identifier = (req.query.identifier || req.query.email || '').trim();
    const method = req.query.method === 'phone' ? 'phone' : 'email';
    if (!identifier || !/^[^\s<>"'`]{3,254}$/.test(identifier)) return res.redirect('/register');

    if (method === 'phone') {
        const pending = await getPendingRegistration(identifier);
        if (!pending) return res.redirect('/register');
        // The code is only ever shown to the browser that started this signup.
        if (!req.session || req.session.pendingPhone !== identifier) return res.redirect('/register');
        const codeResult = await db.execute({
            sql: `SELECT code FROM verification_codes WHERE email = ? AND purpose = 'register' AND used = 0 ORDER BY created_at DESC LIMIT 1`,
            args: [identifier]
        });
        const code = codeResult.rows[0] ? codeResult.rows[0].code : null;
        return res.send(renderVerifyPage(identifier, 'phone', '', false, code));
    }

    // Normally this page is reached mid-registration, with a pending_registrations
    // row already holding a just-sent code. But an existing account can also land
    // here — e.g. a legacy pre-verification account, or one that only just gained
    // an email via the "add email" profile feature — where there's no pending
    // registration and therefore no code has actually been sent yet. Cover that
    // case here instead of silently showing an empty "enter your code" page.
    const pending = await getPendingRegistration(identifier);
    if (!pending) {
        const existingUser = await getUserByEmail(identifier.toLowerCase());
        if (existingUser && !existingUser.is_verified && await codeSendAllowed(identifier.toLowerCase(), 'register')) {
            const code = await createVerificationCode(identifier.toLowerCase(), 'register');
            await sendEmail(identifier.toLowerCase(), 'BirMillat — tasdiqlash kodi', verificationEmailHtml(code));
        }
    }

    res.send(renderVerifyPage(identifier.toLowerCase(), 'email', ''));
});

app.get('/api/verify-check', async (req, res) => {
    try {
        const identifier = (req.query.identifier || '').trim();
        const method = req.query.method === 'phone' ? 'phone' : 'email';
        // Only answers for the phone signup THIS browser started. Otherwise it would let
        // anyone test whether a given phone number or email has an account.
        if (method !== 'phone' || !identifier || !req.session || req.session.pendingPhone !== identifier) {
            return res.json({ verified: false });
        }
        const user = await getUserByPhone(identifier);
        res.json({ verified: !!(user && user.is_verified) });
    } catch (err) {
        console.error('api/verify-check error:', err);
        res.json({ verified: false });
    }
});

app.post('/verify', async (req, res) => {
    try {
        const identifier = (req.body.identifier || req.body.email || '').trim().toLowerCase().slice(0, 254);
        const code = (req.body.code || '').trim();

        const ip = clientIp(req);
        const WINDOW = 15 * 60 * 1000;
        if (rl.isBlocked('verify-id', identifier, 10, WINDOW) || rl.isBlocked('verify-ip', ip, 40, WINDOW)) {
            return res.status(429).send(renderVerifyPage(identifier, 'email', 'Juda ko‘p urinish. 15 daqiqadan so‘ng qayta urinib ko‘ring.', true));
        }

        const result = await verifyCode(identifier, code, 'register');
        if (!result.valid) {
            rl.record('verify-id', identifier, WINDOW);
            rl.record('verify-ip', ip, WINDOW);
            return res.send(renderVerifyPage(identifier, 'email', result.reason, true));
        }

        // Code confirmed — this is normally the moment a brand-new account gets
        // created from a pending registration. But if there's no pending row,
        // this is an existing account that just needed its is_verified flag
        // fixed (see the GET handler above for why that can happen) — verify
        // and log them into their existing account instead of trying to create
        // a new one.
        const pending = await getPendingRegistration(identifier);
        if (!pending) {
            const existingUser = await getUserByEmail(identifier);
            if (!existingUser) {
                return res.send(renderVerifyPage(identifier, 'email', 'So‘rov muddati tugagan. Iltimos, qaytadan ro‘yxatdan o‘ting.', true));
            }
            if (existingUser.is_verified || existingUser.is_blocked) {
                return res.send(renderVerifyPage(identifier, 'email', 'So‘rov muddati tugagan. Iltimos, tizimga kiring.', true));
            }
            await markUserVerified(identifier);
            await establishSession(req, existingUser);
            return res.redirect('/home');
        }

        // Re-check uniqueness right before creating — another user could have
        // taken this username/email in the meantime.
        const existingUsername = await getUser(pending.username);
        const existingEmailAcct = await getUserByEmail(identifier);
        if (existingUsername || existingEmailAcct) {
            await deletePendingRegistration(identifier);
            return res.send(renderVerifyPage(identifier, 'email', 'Bu foydalanuvchi nomi yoki email allaqachon band. Qaytadan ro‘yxatdan o‘ting.', true));
        }

        const userId = await createUserSafely(pending.username, identifier, null, pending.password_hash);
        await deletePendingRegistration(identifier);

        await establishSession(req, { id: userId, username: pending.username });
        res.redirect('/home');
    } catch (err) {
        console.error('Verify error:', err);
        res.send(renderVerifyPage(req.body.identifier || req.body.email || '', 'email', 'Server xatosi', true));
    }
});

app.post('/verify/resend', async (req, res) => {
    try {
        const identifier = (req.body.identifier || req.body.email || '').trim().toLowerCase().slice(0, 254);
        const method = req.body.method === 'phone' ? 'phone' : 'email';
        if (!identifier) return res.redirect('/register');
        const tooMany = 'Juda ko‘p so‘rov. Birozdan so‘ng qayta urinib ko‘ring.';
        if (rl.hit('resend-ip', clientIp(req), 20, 60 * 60 * 1000)) {
            return res.status(429).send(renderVerifyPage(identifier, method, tooMany, true));
        }

        const pending = await getPendingRegistration(identifier);

        if (method === 'phone') {
            // Phone codes are shown on screen, so only to the browser that started this signup.
            if (!pending || !req.session || req.session.pendingPhone !== identifier) return res.redirect('/register');
            if (!(await codeSendAllowed(identifier, 'register'))) {
                return res.redirect(`/verify?identifier=${encodeURIComponent(identifier)}&method=phone`);
            }
            const code = await createVerificationCode(identifier, 'register');
            return res.send(renderVerifyPage(identifier, 'phone', 'Yangi kod tayyor', false, code));
        }

        if (!pending) {
            // An existing account that never finished verifying its email.
            const existingUser = await getUserByEmail(identifier);
            if (!existingUser || existingUser.is_verified) {
                return res.send(renderVerifyPage(identifier, 'email', 'So‘rov muddati tugagan. Iltimos, qaytadan ro‘yxatdan o‘ting.', true));
            }
        }
        if (!(await codeSendAllowed(identifier, 'register'))) {
            return res.send(renderVerifyPage(identifier, 'email', tooMany, true));
        }
        const code = await createVerificationCode(identifier, 'register');
        await sendEmail(identifier, 'BirMillat — tasdiqlash kodi', verificationEmailHtml(code));
        res.send(renderVerifyPage(identifier, 'email', 'Yangi kod yuborildi', false));
    } catch (err) {
        console.error('Resend code error:', err);
        res.send(renderVerifyPage(req.body.identifier || req.body.email || '', 'email', 'Server xatosi', true));
    }
});

app.get('/home', (req, res) => {
    if (!req.session.userId) return res.redirect('/login');
    res.sendFile(path.join(__dirname, 'home.html'));
});

app.get('/recommend', (req, res) => {
    if (!req.session.userId) return res.redirect('/login');
    res.sendFile(path.join(__dirname, 'recommend.html'));
});

app.get('/search', (req, res) => {
    if (!req.session.userId) return res.redirect('/login');
    res.sendFile(path.join(__dirname, 'search.html'));
});

app.get('/messages', (req, res) => {
    if (!req.session.userId) return res.redirect('/login');
    res.sendFile(path.join(__dirname, 'messages.html'));
});

app.get('/contact', (req, res) => {
    res.sendFile(path.join(__dirname, 'contact.html'));
});

app.get('/support', (req, res) => {
    res.sendFile(path.join(__dirname, 'support.html'));
});

app.get('/privacy', (req, res) => {
    res.sendFile(path.join(__dirname, 'privacy-policy.html'));
});

app.get('/about', (req, res) => {
    res.sendFile(path.join(__dirname, 'about.html'));
});

// llms.txt is an emerging convention (like robots.txt / sitemap.xml, but for
// AI systems) — a plain-text summary of what a site is and does, so an AI
// assistant asked about BirMillat has an authoritative source instead of
// guessing or saying it doesn't know.
app.get('/llms.txt', (req, res) => {
    res.type('text/plain').sendFile(path.join(__dirname, 'llms.txt'));
});

app.get('/robots.txt', (req, res) => {
    res.type('text/plain').sendFile(path.join(__dirname, 'robots.txt'));
});

// ---------- BirMillaters (volunteers / coordinators) ----------
const BM_FIELD_LIMITS = { title: 60, region: 60, name: 60, about: 1200, way: 1200, achievements: 1200 };

// ---- Permanent, name-based URLs: /birmillaters/temurbek-ahmedov ----
const SLUG_CYRILLIC = {
    'а': 'a', 'б': 'b', 'в': 'v', 'г': 'g', 'д': 'd', 'е': 'e', 'ё': 'yo', 'ж': 'j', 'з': 'z', 'и': 'i', 'й': 'y',
    'к': 'k', 'л': 'l', 'м': 'm', 'н': 'n', 'о': 'o', 'п': 'p', 'р': 'r', 'с': 's', 'т': 't', 'у': 'u', 'ф': 'f',
    'х': 'x', 'ц': 'ts', 'ч': 'ch', 'ш': 'sh', 'щ': 'sh', 'ъ': '', 'ы': 'i', 'ь': '', 'э': 'e', 'ю': 'yu', 'я': 'ya',
    'қ': 'q', 'ғ': 'g', 'ў': 'o', 'ҳ': 'h'
};
function slugifyName(input) {
    let t = String(input || '').toLowerCase()
        .replace(/[\u02bb\u02bc\u2018\u2019\u0060\u00b4']/g, '')           // o', g', o‘ -> o, g
        .replace(/[а-яёқғўҳ]/g, ch => (SLUG_CYRILLIC[ch] !== undefined ? SLUG_CYRILLIC[ch] : ''));
    t = t.normalize('NFKD').replace(/[\u0300-\u036f]/g, '');
    t = t.replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
    return t.slice(0, 60).replace(/-+$/, '');
}
// Gives a BirMillater a slug once; it never changes afterwards, so shared links keep working.
async function ensureBirmillaterSlug(username) {
    const r = await db.execute({
        sql: `SELECT b.id, b.slug, b.username, b.display_name, u.name AS user_name
              FROM birmillaters b LEFT JOIN users u ON u.username = b.username
              WHERE b.username = ? COLLATE NOCASE LIMIT 1`,
        args: [username]
    });
    const row = r.rows[0];
    if (!row) return null;
    if (row.slug) return row.slug;
    const base = slugifyName(row.display_name || row.user_name || '') || slugifyName(row.username) || 'birmillater';
    let candidate = base;
    for (let i = 2; i < 200; i++) {
        const taken = await db.execute({ sql: 'SELECT 1 FROM birmillaters WHERE slug = ? LIMIT 1', args: [candidate] });
        if (!taken.rows.length) break;
        candidate = `${base}-${i}`;
    }
    await db.execute({ sql: 'UPDATE birmillaters SET slug = ? WHERE id = ?', args: [candidate, row.id] });
    return candidate;
}
async function backfillBirmillaterSlugs() {
    const r = await db.execute(`SELECT username FROM birmillaters WHERE slug IS NULL OR slug = ''`);
    for (const row of r.rows) await ensureBirmillaterSlug(row.username);
}
async function birmillaterPageUrl(username) {
    const slug = await ensureBirmillaterSlug(username);
    return `${SITE_URL}/birmillaters/${encodeURIComponent(slug || username)}`;
}

// Accepts "@name", "name" or a full link and returns a clean https link, or
// null if it is not a link to the expected site. "-" is handled by the caller.
function normalizeBirmillaterSocial(kind, raw) {
    let v = String(raw || '').trim();
    if (!v) return null;
    const hosts = {
        instagram: ['instagram.com', 'www.instagram.com'],
        linkedin: ['linkedin.com', 'www.linkedin.com', 'uz.linkedin.com'],
        telegram: ['t.me', 'telegram.me']
    }[kind];
    if (!/^https?:\/\//i.test(v)) {
        v = v.replace(/^@/, '').replace(/^\/+/, '');
        if (!v || !/^[\w.\-\/]+$/.test(v)) return null;
        if (kind === 'instagram') v = 'https://instagram.com/' + v;
        else if (kind === 'telegram') v = 'https://t.me/' + v;
        else v = 'https://www.linkedin.com/' + (v.startsWith('in/') ? v : 'in/' + v);
    }
    try {
        const u = new URL(v);
        if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
        if (!hosts.includes(u.hostname.toLowerCase())) return null;
        u.protocol = 'https:';
        return u.toString();
    } catch (e) {
        return null;
    }
}

const BM_SELECT = `
    SELECT b.*, u.name AS user_name, u.photo_url AS user_photo_url
    FROM birmillaters b
    LEFT JOIN users u ON u.username = b.username`;

function birmillaterToPublic(row, full) {
    const out = {
        username: row.username,
        slug: row.slug || row.username,
        name: row.display_name || row.user_name || row.username,
        title: row.title || '',
        region: row.region || '',
        photo: row.photo_url || row.user_photo_url || null,
        bio: row.about ? seoCut(row.about, 110) : ''   // short teaser shown when a card is hovered
    };
    if (full) {
        out.about = row.about || '';
        out.myWay = row.my_way || '';
        out.achievements = row.achievements || '';
        out.createdAt = row.created_at || null;
        out.updatedAt = row.updated_at || null;
        out.instagram = row.instagram || '';
        out.linkedin = row.linkedin || '';
        out.telegram = row.telegram || '';
    }
    return out;
}

async function getActiveBirmillaters() {
    const r = await db.execute(`${BM_SELECT} WHERE b.is_active = 1 ORDER BY b.sort_order ASC, b.id ASC`);
    return r.rows;
}
async function getBirmillaterRow(username) {
    const r = await db.execute({ sql: `${BM_SELECT} WHERE b.username = ? COLLATE NOCASE LIMIT 1`, args: [username] });
    return r.rows[0] || null;
}
// Public pages are addressed by slug; older username links still resolve (and get redirected).
async function getBirmillaterBySlugOrUsername(identifier) {
    const id = String(identifier || '').trim();
    if (!id) return null;
    let r = await db.execute({ sql: `${BM_SELECT} WHERE b.slug = ? LIMIT 1`, args: [id.toLowerCase()] });
    if (r.rows[0]) return r.rows[0];
    r = await db.execute({ sql: `${BM_SELECT} WHERE b.username = ? COLLATE NOCASE LIMIT 1`, args: [id] });
    return r.rows[0] || null;
}

// ---------- BirMillaters: search-engine friendly pages ----------
// The two public pages are rendered on the server, so a crawler receives the
// real name, text, links and metadata in the HTML itself (no JavaScript needed).
// Everything shown comes from the admin-managed BirMillaters records and the
// member's real public activity; nothing is generated or invented.
const SEO_ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
function seoEsc(v) { return String(v == null ? '' : v).replace(/[&<>"']/g, c => SEO_ESC[c]); }
function seoJson(obj) { return JSON.stringify(obj).replace(/</g, '\\u003c'); }
function seoAbsUrl(u) {
    const t = String(u || '').trim();
    if (!t) return null;
    if (/^https?:\/\//i.test(t)) return t;
    if (t.startsWith('//')) return 'https:' + t;
    if (t.startsWith('/')) return SITE_URL + t;
    return null;
}
function seoCut(text, max) {
    const t = String(text || '').replace(/\s+/g, ' ').trim();
    if (t.length <= max) return t;
    const cut = t.slice(0, max - 1);
    const sp = cut.lastIndexOf(' ');
    return (sp > max * 0.6 ? cut.slice(0, sp) : cut).replace(/[\s,.;:\u2013\u2014-]+$/, '') + '\u2026';
}
function seoInitials(name) {
    return String(name || '?').trim().split(/\s+/).slice(0, 2).map(w => w.charAt(0).toUpperCase()).join('') || '?';
}
function seoDate(ms) {
    const d = new Date(Number(ms));
    return Number.isNaN(d.getTime()) ? null : d.toISOString().slice(0, 10);
}
function seoReadTemplate(file) {
    return fs.readFileSync(path.join(__dirname, file), 'utf8').replace(/\r\n/g, '\n');
}
// Swaps the template's <title> and description and appends canonical / robots /
// Open Graph / Twitter / JSON-LD to <head>.
function seoInject(html, { title, description, extraHead }) {
    return html
        .replace(/<title>[\s\S]*?<\/title>/, () => `<title>${seoEsc(title)}</title>`)
        .replace(/<meta name="description"[^>]*>/, () => `<meta name="description" content="${seoEsc(description)}">`)
        .replace('</head>', () => `${extraHead}\n</head>`);
}
function seoHead({ canonical, robots, ogType, title, description, image, imageAlt, twitterCard, jsonLd }) {
    const lines = [
        `<link rel="canonical" href="${seoEsc(canonical)}">`,
        `<meta name="robots" content="${robots}">`,
        `<meta property="og:type" content="${ogType}">`,
        `<meta property="og:site_name" content="BirMillat">`,
        `<meta property="og:locale" content="uz_UZ">`,
        `<meta property="og:title" content="${seoEsc(title)}">`,
        `<meta property="og:description" content="${seoEsc(description)}">`,
        `<meta property="og:url" content="${seoEsc(canonical)}">`,
        `<meta property="og:image" content="${seoEsc(image)}">`,
        `<meta property="og:image:alt" content="${seoEsc(imageAlt)}">`,
        `<meta name="twitter:card" content="${twitterCard}">`,
        `<meta name="twitter:title" content="${seoEsc(title)}">`,
        `<meta name="twitter:description" content="${seoEsc(description)}">`,
        `<meta name="twitter:image" content="${seoEsc(image)}">`,
        `<meta name="twitter:image:alt" content="${seoEsc(imageAlt)}">`
    ];
    for (const block of jsonLd) lines.push(`<script type="application/ld+json">${seoJson(block)}</script>`);
    return lines.join('\n');
}

// Real public activity of the member (same account as the BirMillater).
async function getBirmillaterContributions(username) {
    const safe = (p) => p.then(r => r.rows).catch(() => []);
    const [events, articles, volunteer, totals] = await Promise.all([
        safe(db.execute({
            sql: `SELECT e.id, e.title, e.event_date FROM events e JOIN users u ON u.id = e.creator_id
                  WHERE u.username = ? COLLATE NOCASE AND e.status = 'approved' ORDER BY e.event_date DESC LIMIT 6`,
            args: [username]
        })),
        safe(db.execute({
            sql: `SELECT a.id, a.title, a.created_at FROM articles a JOIN users u ON u.id = a.author_id
                  WHERE u.username = ? COLLATE NOCASE ORDER BY a.created_at DESC LIMIT 6`,
            args: [username]
        })),
        safe(db.execute({
            sql: `SELECT v.id, v.title, v.created_at FROM volunteer_opportunities v JOIN users u ON u.id = v.creator_id
                  WHERE u.username = ? COLLATE NOCASE AND v.status = 'active' ORDER BY v.created_at DESC LIMIT 6`,
            args: [username]
        })),
        // Real totals for the profile's statistics (the lists above are capped at 6 each).
        db.execute({
            sql: `SELECT
                    (SELECT COUNT(*) FROM events e JOIN users u ON u.id = e.creator_id WHERE u.username = ? COLLATE NOCASE AND e.status = 'approved') AS events,
                    (SELECT COUNT(*) FROM articles a JOIN users u ON u.id = a.author_id WHERE u.username = ? COLLATE NOCASE) AS articles,
                    (SELECT COUNT(*) FROM volunteer_opportunities v JOIN users u ON u.id = v.creator_id WHERE u.username = ? COLLATE NOCASE AND v.status = 'active') AS volunteer`,
            args: [username, username, username]
        }).then(r => r.rows[0]).catch(() => null)
    ]);
    const counts = totals
        ? { events: Number(totals.events), articles: Number(totals.articles), volunteer: Number(totals.volunteer) }
        : { events: events.length, articles: articles.length, volunteer: volunteer.length };
    return { events, articles, volunteer, counts };
}

function birmillaterAltText(pub) {
    return `${pub.name} \u2014 BirMillat${pub.title ? ', ' + pub.title : ''}${pub.region ? ', ' + pub.region : ''}`;
}

function birmillaterProfileSeo(row) {
    const pub = birmillaterToPublic(row, true);
    const url = `${SITE_URL}/birmillaters/${encodeURIComponent(pub.slug)}`;
    let title = `${pub.name}${pub.title ? ' \u2014 ' + pub.title : ''}${pub.region ? ', ' + pub.region : ''} | BirMillat`;
    if (title.length > 70) title = `${pub.name}${pub.title ? ' \u2014 ' + pub.title : ''} | BirMillat`;
    if (title.length > 70) title = `${pub.name} | BirMillat`;
    const lead = `${pub.name} \u2014 ${pub.title || 'BirMillater'}, BirMillat${pub.region ? ' (' + pub.region + ')' : ''}.`;
    const description = seoCut(lead + (pub.about ? ' ' + pub.about : " BirMillat \u2014 O'zbekiston yoshlari uchun platforma."), 158);
    const photo = seoAbsUrl(pub.photo);
    const image = photo || `${SITE_URL}/logo.png`;
    const alt = photo ? birmillaterAltText(pub) : 'BirMillat logotipi';

    const person = { '@type': 'Person', '@id': `${url}#person`, name: pub.name, url };
    if (photo) person.image = photo;
    if (pub.title) person.jobTitle = pub.title;
    if (pub.about) person.description = seoCut(pub.about, 300);
    if (pub.region) person.workLocation = { '@type': 'Place', name: pub.region };
    person.memberOf = { '@type': 'Organization', name: 'BirMillat', url: SITE_URL };
    const sameAs = [pub.linkedin, pub.instagram, pub.telegram].filter(Boolean);
    if (sameAs.length) person.sameAs = sameAs;

    const page = {
        '@context': 'https://schema.org', '@type': 'ProfilePage', '@id': url, url,
        name: `${pub.name} \u2014 BirMillat`, inLanguage: 'uz',
        isPartOf: { '@type': 'WebSite', name: 'BirMillat', url: SITE_URL },
        mainEntity: person
    };
    const created = seoDate(pub.createdAt), modified = seoDate(pub.updatedAt);
    if (created) page.dateCreated = created;
    if (modified) page.dateModified = modified;

    const crumbs = {
        '@context': 'https://schema.org', '@type': 'BreadcrumbList',
        itemListElement: [
            { '@type': 'ListItem', position: 1, name: 'BirMillat', item: `${SITE_URL}/` },
            { '@type': 'ListItem', position: 2, name: 'BirMillaters', item: `${SITE_URL}/birmillaters` },
            { '@type': 'ListItem', position: 3, name: pub.name, item: url }
        ]
    };
    return {
        pub, url, title, description,
        extraHead: seoHead({
            canonical: url, robots: 'index,follow,max-image-preview:large', ogType: 'profile',
            title, description, image, imageAlt: alt, twitterCard: photo ? 'summary' : 'summary',
            jsonLd: [page, crumbs]
        })
    };
}

function renderBirmillaterProfileBody(pub, contrib, others) {
    const e = seoEsc;
    const photo = seoAbsUrl(pub.photo);
    const fmtDate = d => (d ? String(d).split('-').reverse().join('.') : '');

    // ---- contact: BirMillat messaging first, then only the links that really exist ----
    const socials = [
        ['linkedin', 'fa-brands fa-linkedin-in', 'LinkedIn'],
        ['instagram', 'fa-brands fa-instagram', 'Instagram'],
        ['telegram', 'fa-brands fa-telegram', 'Telegram']
    ].filter(x => pub[x[0]]).map(x =>
        `<a class="bd-social" href="${e(pub[x[0]])}" target="_blank" rel="me noopener noreferrer" aria-label="${x[2]}: ${e(pub.name)}"><i class="${x[1]}" aria-hidden="true"></i> ${x[2]}</a>`
    ).join('');
    const contact = `<section class="bd-contact bd-glass"><h2><i class="fas fa-paper-plane" aria-hidden="true"></i> Bog'lanish</h2>
                    <a class="bd-write" data-username="${e(pub.username)}" href="/messages?with=${encodeURIComponent(pub.username)}"><i class="fas fa-comment-dots" aria-hidden="true"></i> BirMillat'da yozing</a>
                    <p class="bd-write-note">${e(pub.name)} bilan BirMillat ichida to'g'ridan-to'g'ri suhbat boshlanadi</p>
                    ${socials ? `<div class="bd-socials">${socials}</div>` : ''}</section>`;

    // ---- written sections (long ones are clamped in the browser, with a "read more" button) ----
    const textCard = (icon, heading, text) => text
        ? `<section class="bd-card bd-text"><h2><i class="fas ${icon}" aria-hidden="true"></i> ${heading}</h2><p class="bd-clamp">${e(text)}</p><button type="button" class="bd-more" hidden aria-expanded="false">Davomini o'qish</button></section>` : '';
    const sections = textCard('fa-user', 'Men haqimda', pub.about) +
        textCard('fa-star', "Mening yo'lim", pub.myWay) +
        textCard('fa-trophy', 'Yutuqlari va hissasi', pub.achievements);

    // ---- BirMillat activity: real totals + one chronological list of what they actually did ----
    const items = []
        .concat(contrib.events.map(it => ({ cls: 'ev', label: 'Tadbir', title: it.title, href: `/events/${it.id}`, ts: it.event_date })))
        .concat(contrib.articles.map(it => ({ cls: 'ar', label: 'Maqola', title: it.title, href: `/articles/${it.id}`, ts: it.created_at })))
        .concat(contrib.volunteer.map(it => ({ cls: 'vo', label: 'Volontyorlik', title: it.title, href: `/volunteer/${it.id}`, ts: it.created_at })))
        .sort((x, y) => (Number(y.ts) || 0) - (Number(x.ts) || 0));
    const actRow = it => {
        const d = seoDate(it.ts);
        return `<li class="bd-act"><span class="bd-tag ${it.cls}">${it.label}</span><a href="${it.href}">${e(it.title)}</a>${d ? `<time datetime="${d}">${fmtDate(d)}</time>` : ''}</li>`;
    };
    const counts = contrib.counts || {};
    const stat = (n, label) => n > 0 ? `<div class="bd-stat"><b>${n}</b><span>${label}</span></div>` : '';
    const stats = stat(counts.events, 'Tashkil qilgan tadbir') + stat(counts.articles, 'Maqola') + stat(counts.volunteer, "Volontyorlik e'loni");
    const activityBox = items.length
        ? `<section class="bd-card bd-contrib"><h2><i class="fas fa-bolt" aria-hidden="true"></i> BirMillat'dagi faoliyati</h2>${stats ? `<div class="bd-stats">${stats}</div>` : ''}<ul class="bd-acts">${items.slice(0, 6).map(actRow).join('')}</ul>${items.length > 6 ? `<details class="bd-rest"><summary>Yana ${items.length - 6} ta ko'rsatish</summary><ul class="bd-acts">${items.slice(6).map(actRow).join('')}</ul></details>` : ''}</section>` : '';

    // ---- other members: compact, clickable ----
    const othersBox = others.length
        ? `<nav class="bd-others" aria-label="Boshqa BirMillaterlar"><h2>Boshqa BirMillaterlar</h2><div class="bd-other-grid">${others.map(o => {
            const ph = seoAbsUrl(o.photo);
            return `<a class="bd-other" href="/birmillaters/${encodeURIComponent(o.slug)}"><span class="bd-mini${ph ? '' : ' no-img'}"><span class="bd-initials" aria-hidden="true">${e(seoInitials(o.name))}</span>${ph ? `<img src="${e(ph)}" alt="" loading="lazy" width="46" height="46" onerror="this.parentNode.classList.add('no-img');this.remove()">` : ''}</span><span class="bd-other-txt"><b>${e(o.name)}</b>${o.title ? `<span>${e(o.title)}</span>` : ''}${o.region ? `<span>${e(o.region)}</span>` : ''}</span></a>`;
        }).join('')}</div><p class="bd-all"><a href="/birmillaters">Barcha BirMillaterlarni ko'rish <i class="fas fa-arrow-right" aria-hidden="true"></i></a></p></nav>` : '';

    return `
                <div class="bd-stage"><div class="bd-grid">
                    <section class="bd-id-card bd-glass">
                        <div class="bd-photo${photo ? '' : ' no-img'}">
                            <div class="bd-initials" aria-hidden="true">${e(seoInitials(pub.name))}</div>
                            ${photo ? `<img src="${e(photo)}" alt="${e(birmillaterAltText(pub))}" width="140" height="140" onerror="this.parentNode.classList.add('no-img');this.remove()">` : ''}
                        </div>
                        <div class="bd-id">
                            <h1>${e(pub.name)}</h1>
                            ${pub.title ? `<p class="bd-role"><span class="bd-pill">${e(pub.title)}</span></p>` : ''}
                            ${pub.region ? `<p class="bd-region"><i class="fas fa-location-dot" aria-hidden="true"></i> ${e(pub.region)}</p>` : ''}
                            <a class="bd-chip" id="bdRatingChip" href="#bdRating" hidden></a>
                        </div>
                    </section>
                    <div class="bd-main">${sections}${activityBox}<section class="bd-card bd-rating" id="bdRating" data-slug="${e(pub.slug)}" aria-live="polite"><h2><i class="fas fa-star" aria-hidden="true"></i> Reyting</h2><div class="bdr-body"><p class="bd-muted">Yuklanmoqda…</p></div></section></div>
                    ${contact}
                    ${othersBox}
                </div></div>`;
}

function renderBirmillaterCard(pub) {
    const e = seoEsc;
    const photo = seoAbsUrl(pub.photo);
    return `
                <a class="bm-card" href="/birmillaters/${encodeURIComponent(pub.slug)}" aria-label="${e(pub.name)}">
                    <div class="bm-photo${photo ? '' : ' no-img'}">
                        <div class="bm-initials" aria-hidden="true">${e(seoInitials(pub.name))}</div>
                        ${photo ? `<img src="${e(photo)}" alt="${e(birmillaterAltText(pub))}" loading="lazy" onerror="this.parentNode.classList.add('no-img');this.remove()">` : ''}
                        ${pub.bio ? `<p class="bm-bio">${e(pub.bio)}</p>` : ''}
                        <div class="bm-name-tag">${e(pub.name)}</div>
                    </div>
                    <div class="bm-info">
                        <div class="bm-info-text">
                            <h2 class="bm-title">${e(pub.title || 'BirMillater')}</h2>
                            ${pub.region ? `<p class="bm-region"><i class="fas fa-location-dot"></i> ${e(pub.region)}</p>` : ''}
                            ${renderRatingStarLine(pub)}
                        </div>
                        <span class="bm-go" aria-hidden="true"><i class="fas fa-arrow-right"></i></span>
                    </div>
                </a>`;
}

// ---------- BirMillater ratings (anonymous, 1-5 stars) ----------
// RATING_SECRET: long random value in Render's Environment tab. Never change it afterwards, otherwise
// people could vote a second time (their old votes can no longer be matched to them).
const RATING_SECRET = (process.env.RATING_SECRET || '').trim();
// Averages, counts and the breakdown are shown only from this many votes, so that with one or two
// voters nobody can guess who gave which score.
const RATING_MIN_VISIBLE = 3;
if (!RATING_SECRET) console.warn('WARNING: RATING_SECRET is not set - BirMillater ratings are read-only until it is.');

function ratingKey(userId, birmillaterId) {
    return crypto.createHmac('sha256', RATING_SECRET).update(`${userId}:${birmillaterId}`).digest('hex');
}

let ratingCache = { at: 0, map: null };
function invalidateRatingCache() { ratingCache = { at: 0, map: null }; }
async function getRatingSummaries() {
    if (ratingCache.map && Date.now() - ratingCache.at < 30000) return ratingCache.map;
    const r = await db.execute(`SELECT birmillater_id, stars, COUNT(*) AS n FROM birmillater_ratings GROUP BY birmillater_id, stars`);
    const map = new Map();
    for (const row of r.rows) {
        const id = Number(row.birmillater_id), stars = Number(row.stars), n = Number(row.n);
        const e = map.get(id) || { count: 0, sum: 0, dist: [0, 0, 0, 0, 0] };
        e.count += n; e.sum += stars * n; e.dist[stars - 1] += n;
        map.set(id, e);
    }
    ratingCache = { at: Date.now(), map };
    return map;
}
// What the public may see: nothing at all until there are enough votes.
function publicRating(entry) {
    if (!entry || entry.count < RATING_MIN_VISIBLE) return null;
    return { average: Math.round((entry.sum / entry.count) * 10) / 10, count: entry.count, distribution: entry.dist.slice() };
}
// Best-rated first. Fair ranking: a weighted ("Bayesian") score, so 3 votes of 5.0 do not beat 4.8 from 50 votes.
// Only people whose rating is already public (enough votes) are ranked; everyone else keeps the admin's
// order below them, so the order never reveals anything about ratings that are still hidden.
const RATING_RANK_WEIGHT = 5; // how many "average" votes a newcomer starts with
async function sortBirmillatersByRating(rows) {
    try {
        const map = await getRatingSummaries();
        const rated = [], rest = [];
        rows.forEach((r, i) => {
            const e = map.get(Number(r.id));
            if (e && e.count >= RATING_MIN_VISIBLE) rated.push({ r, i, n: e.count, avg: e.sum / e.count });
            else rest.push(r);
        });
        if (!rated.length) return rows;
        const overall = rated.reduce((a, x) => a + x.avg * x.n, 0) / rated.reduce((a, x) => a + x.n, 0);
        const score = x => (x.n / (x.n + RATING_RANK_WEIGHT)) * x.avg + (RATING_RANK_WEIGHT / (x.n + RATING_RANK_WEIGHT)) * overall;
        rated.sort((a, b) => (score(b) - score(a)) || (b.n - a.n) || (a.i - b.i));
        return rated.map(x => x.r).concat(rest);
    } catch (err) {
        console.error('sortBirmillatersByRating failed:', err.message);
        return rows;
    }
}
async function attachRatings(pubs, rows) {
    try {
        const map = await getRatingSummaries();
        pubs.forEach((p, i) => {
            const s = publicRating(map.get(Number(rows[i].id)));
            if (s) p.rating = { average: s.average, count: s.count };
        });
    } catch (err) { console.error('attachRatings failed:', err.message); }
}

// Who is looking, and may they vote?
async function ratingViewerState(req, row) {
    if (!req.session || !req.session.userId) return { loggedIn: false, canRate: false, reason: 'login' };
    const me = await getUserById(req.session.userId);
    if (!me) return { loggedIn: false, canRate: false, reason: 'login' };
    if (String(me.username || '').toLowerCase() === String(row.username || '').toLowerCase()) return { loggedIn: true, me, canRate: false, reason: 'self' };
    if (Number(me.is_blocked) === 1) return { loggedIn: true, me, canRate: false, reason: 'blocked' };
    return { loggedIn: true, me, canRate: true };
}
async function ratingResponse(row, viewer) {
    const map = await getRatingSummaries();
    let mine = null;
    if (RATING_SECRET && viewer.canRate) {
        const r = await db.execute({
            sql: 'SELECT stars FROM birmillater_ratings WHERE birmillater_id = ? AND rater_key = ?',
            args: [row.id, ratingKey(viewer.me.id, row.id)]
        });
        if (r.rows[0]) mine = Number(r.rows[0].stars);
    }
    return {
        summary: publicRating(map.get(Number(row.id))),
        minVisible: RATING_MIN_VISIBLE,
        loggedIn: viewer.loggedIn,
        canRate: viewer.canRate && !!RATING_SECRET,
        reason: viewer.canRate && !RATING_SECRET ? 'unavailable' : (viewer.reason || null),
        mine
    };
}
const ratingHits = new Map(); // userId -> recent write times (in memory is fine for a simple brake)
function ratingRateLimitOk(userId) {
    const now = Date.now(), hour = 3600000;
    const list = (ratingHits.get(userId) || []).filter(t => now - t < hour);
    if (list.length >= 30) { ratingHits.set(userId, list); return false; }
    list.push(now); ratingHits.set(userId, list);
    return true;
}
setInterval(() => { const now = Date.now(); for (const [k, v] of ratingHits) if (!v.some(t => now - t < 3600000)) ratingHits.delete(k); }, 3600000).unref();

function renderRatingStarLine(pub) {
    return pub.rating
        ? `<p class="bm-rate" aria-label="Reyting ${pub.rating.average.toFixed(1)} / 5, ${pub.rating.count} ta baho"><i class="fas fa-star" aria-hidden="true"></i> <b>${pub.rating.average.toFixed(1)}</b> <span>(${pub.rating.count})</span></p>`
        : '';
}

function sendBirmillaterNotFound(res) {
    let html = seoReadTemplate('birmillater-detail.html');
    html = seoInject(html, {
        title: 'BirMillater topilmadi | BirMillat',
        description: "Bu BirMillater topilmadi yoki sahifasi yashirilgan.",
        extraHead: `<meta name="robots" content="noindex,follow">`
    });
    html = html.replace('<div id="bdRoot"><div class="bd-skel"></div></div>', () =>
        `<div id="bdRoot" data-ssr="1"><div class="bd-state"><div style="font-size:2.4rem;margin-bottom:.6rem;">\uD83D\uDD0E</div>
                 <p>Bu BirMillater topilmadi yoki sahifasi yashirilgan.</p>
                 <p><a href="/birmillaters">Barcha BirMillaterlarni ko'rish</a></p></div></div>`);
    res.status(404).type('html').send(html);
}

app.get('/birmillaters', async (req, res) => {
    try {
        const rows = await sortBirmillatersByRating(await getActiveBirmillaters());
        for (const r of rows) if (!r.slug) r.slug = await ensureBirmillaterSlug(r.username);
        const list = rows.map(r => birmillaterToPublic(r, false));
        await attachRatings(list, rows);
        const url = `${SITE_URL}/birmillaters`;
        const title = 'BirMillaters \u2014 BirMillat koordinatorlari va volontyorlari';
        const description = "BirMillat koordinatorlari va volontyorlari: har birining ochiq sahifasi \u2014 kim, qayerdan va yo'li. BirMillat'da to'g'ridan-to'g'ri yozing.";
        const collection = {
            '@context': 'https://schema.org', '@type': 'CollectionPage', '@id': url, url,
            name: 'BirMillaters', description, inLanguage: 'uz',
            isPartOf: { '@type': 'WebSite', name: 'BirMillat', url: SITE_URL },
            mainEntity: {
                '@type': 'ItemList', numberOfItems: list.length,
                itemListElement: list.map((p, i) => ({
                    '@type': 'ListItem', position: i + 1, name: p.name,
                    url: `${SITE_URL}/birmillaters/${encodeURIComponent(p.slug)}`
                }))
            }
        };
        const crumbs = {
            '@context': 'https://schema.org', '@type': 'BreadcrumbList',
            itemListElement: [
                { '@type': 'ListItem', position: 1, name: 'BirMillat', item: `${SITE_URL}/` },
                { '@type': 'ListItem', position: 2, name: 'BirMillaters', item: url }
            ]
        };
        let html = seoReadTemplate('birmillaters.html');
        html = seoInject(html, {
            title, description,
            extraHead: seoHead({
                canonical: url, robots: 'index,follow,max-image-preview:large', ogType: 'website', title, description,
                image: `${SITE_URL}/logo.png`, imageAlt: 'BirMillat logotipi', twitterCard: 'summary', jsonLd: [collection, crumbs]
            })
        });
        const gridRe = /<div class="bm-grid" id="bmGrid">[\s\S]*?<\/div>(?=\s*<section class="bm-join">)/;
        const grid = list.length
            ? `<div class="bm-grid" id="bmGrid" data-ssr="1">${list.map(renderBirmillaterCard).join('')}</div>`
            : `<div class="bm-grid" id="bmGrid" data-ssr="1"><div class="bm-empty">Hozircha BirMillaterlar qo'shilmagan. Tez orada!</div></div>`;
        html = html.replace(gridRe, () => grid);
        html = html.replace('<div class="bm-count" id="bmCount" aria-live="polite"></div>', () =>
            `<div class="bm-count" id="bmCount" aria-live="polite">${list.length ? list.length + ' ta BirMillater' : ''}</div>`);
        res.set('Cache-Control', 'public, max-age=60').type('html').send(html);
    } catch (err) {
        console.error('GET /birmillaters error:', err);
        res.sendFile(path.join(__dirname, 'birmillaters.html'));
    }
});

app.get('/birmillaters/:slug', async (req, res) => {
    try {
        const row = await getBirmillaterBySlugOrUsername(req.params.slug);
        if (!row || !row.is_active) return sendBirmillaterNotFound(res);
        if (!row.slug) row.slug = await ensureBirmillaterSlug(row.username);
        // One permanent address per person: usernames and other spellings redirect to the slug.
        if (req.params.slug !== row.slug) return res.redirect(301, `/birmillaters/${encodeURIComponent(row.slug)}`);

        const seo = birmillaterProfileSeo(row);
        const [contrib, all] = await Promise.all([getBirmillaterContributions(row.username), getActiveBirmillaters()]);
        const others = all.filter(r => r.username !== row.username).slice(0, 4).map(r => birmillaterToPublic({ ...r, slug: r.slug || r.username }, false));

        let html = seoReadTemplate('birmillater-detail.html');
        html = seoInject(html, { title: seo.title, description: seo.description, extraHead: seo.extraHead });
        html = html.replace('<div id="bdRoot"><div class="bd-skel"></div></div>', () =>
            `<div id="bdRoot" data-ssr="1">${renderBirmillaterProfileBody(seo.pub, contrib, others)}</div>`);
        res.set('Cache-Control', 'public, max-age=60').type('html').send(html);
    } catch (err) {
        console.error('GET /birmillaters/:slug error:', err);
        res.sendFile(path.join(__dirname, 'birmillater-detail.html'));
    }
});
app.get('/api/birmillaters', async (req, res) => {
    try {
        const rows = await sortBirmillatersByRating(await getActiveBirmillaters());
        const list = rows.map(r => birmillaterToPublic(r, false));
        await attachRatings(list, rows);
        res.set('Cache-Control', 'public, max-age=60');
        res.json(list);
    } catch (err) {
        console.error('GET /api/birmillaters error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});
app.get('/api/birmillaters/:slug', async (req, res) => {
    try {
        const row = await getBirmillaterBySlugOrUsername(req.params.slug);
        if (!row || !row.is_active) return res.status(404).json({ error: 'Topilmadi' });
        res.set('Cache-Control', 'public, max-age=60');
        res.json(birmillaterToPublic(row, true));
    } catch (err) {
        console.error('GET /api/birmillaters/:slug error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---- Anonymous ratings ----
// Nothing here ever returns who voted. A viewer only gets the totals, plus their OWN vote.
app.get('/api/birmillaters/:slug/rating', async (req, res) => {
    res.set('Cache-Control', 'private, no-store');
    try {
        const row = await getBirmillaterBySlugOrUsername(req.params.slug);
        if (!row || !row.is_active) return res.status(404).json({ error: 'Topilmadi' });
        res.json(await ratingResponse(row, await ratingViewerState(req, row)));
    } catch (err) {
        console.error('GET /api/birmillaters/:slug/rating error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.put('/api/birmillaters/:slug/rating', async (req, res) => {
    res.set('Cache-Control', 'private, no-store');
    try {
        if (!req.session.userId) return res.status(401).json({ error: 'Baholash uchun kiring' });
        if (!RATING_SECRET) return res.status(503).json({ error: 'Baholash hozircha ishlamayapti' });
        const row = await getBirmillaterBySlugOrUsername(req.params.slug);
        if (!row || !row.is_active) return res.status(404).json({ error: 'Topilmadi' });
        const stars = Number(req.body && req.body.stars);
        if (!Number.isInteger(stars) || stars < 1 || stars > 5) return res.status(400).json({ error: '1 dan 5 gacha baho tanlang' });
        const viewer = await ratingViewerState(req, row);
        if (!viewer.canRate) {
            const msg = viewer.reason === 'self' ? "O'zingizni baholay olmaysiz"
                : viewer.reason === 'blocked' ? 'Akkauntingiz cheklangan' : 'Baholash uchun kiring';
            return res.status(viewer.reason === 'login' ? 401 : 403).json({ error: msg });
        }
        if (!ratingRateLimitOk(viewer.me.id)) return res.status(429).json({ error: "Juda ko'p urinish. Birozdan so'ng qayta urinib ko'ring" });
        await db.execute({
            sql: `INSERT INTO birmillater_ratings (birmillater_id, rater_key, stars) VALUES (?, ?, ?)
                  ON CONFLICT (birmillater_id, rater_key) DO UPDATE SET stars = excluded.stars`,
            args: [row.id, ratingKey(viewer.me.id, row.id), stars]
        });
        invalidateRatingCache();
        res.json(await ratingResponse(row, viewer));
    } catch (err) {
        console.error('PUT /api/birmillaters/:slug/rating error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.delete('/api/birmillaters/:slug/rating', async (req, res) => {
    res.set('Cache-Control', 'private, no-store');
    try {
        if (!req.session.userId) return res.status(401).json({ error: 'Baholash uchun kiring' });
        if (!RATING_SECRET) return res.status(503).json({ error: 'Baholash hozircha ishlamayapti' });
        const row = await getBirmillaterBySlugOrUsername(req.params.slug);
        if (!row || !row.is_active) return res.status(404).json({ error: 'Topilmadi' });
        const viewer = await ratingViewerState(req, row);
        if (!viewer.canRate) return res.status(viewer.reason === 'login' ? 401 : 403).json({ error: 'Mumkin emas' });
        if (!ratingRateLimitOk(viewer.me.id)) return res.status(429).json({ error: "Juda ko'p urinish. Birozdan so'ng qayta urinib ko'ring" });
        await db.execute({
            sql: 'DELETE FROM birmillater_ratings WHERE birmillater_id = ? AND rater_key = ?',
            args: [row.id, ratingKey(viewer.me.id, row.id)]
        });
        invalidateRatingCache();
        res.json(await ratingResponse(row, viewer));
    } catch (err) {
        console.error('DELETE /api/birmillaters/:slug/rating error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---- Admin bot: /bm commands ----
const adminBmPhotoDrafts = new Map(); // admin chat id -> username waiting for a photo

function birmillaterAdminHelp() {
    return `<b>BirMillaters boshqaruvi</b>\n\n` +
        `/addbirmillater — yangi BirMillater qo'shish (bot savollar beradi, hech narsa yozish shart emas)\n\n` +
        `Alohida o'zgartirish uchun:\n` +
        `/bm_add @username — saytdagi foydalanuvchini BirMillater qilib qo'shish\n` +
        `/bm_photo @username — rasm o'rnatish (keyin rasm yuboring, yoki rasmga shu buyruqni izoh qilib yozing)\n` +
        `/bm_name @username Ism Familiya\n` +
        `/bm_title @username Hududiy koordinator\n` +
        `/bm_region @username Jizzax viloyati\n` +
        `/bm_about @username "Men haqimda" matni\n` +
        `/bm_way @username "Mening yo'lim" matni\n` +
        `/bm_achievements @username Yutuqlari va hissasi (faqat haqiqiy ma'lumot)\n` +
        `/bm_instagram @username @nom yoki havola\n` +
        `/bm_linkedin @username havola\n` +
        `/bm_telegram @username @nom\n` +
        `/bm_order @username 1 — tartib raqami (kichigi birinchi)\n` +
        `/bm_slug @username temurbek-ahmedov — sahifa manzilini tuzatish (kamdan-kam kerak)\n` +
        `/bm_hide @username — vaqtincha yashirish, /bm_show — qaytarish\n` +
        `/bm_remove @username — ro'yxatdan butunlay olib tashlash\n` +
        `/birmillaters — hammasini ko'rish\n\n` +
        `Maydonni tozalash uchun qiymat o'rniga <code>-</code> yozing.`;
}

// ---- Guided "/addbirmillater": the bot asks one question at a time ----
// Buttons below the chat replace typing "/" or "-": the admin only taps
// "skip" or "cancel", or answers the question.
const adminBmWizards = new Map(); // admin chat id -> { step, data }
const BM_SKIP = "⏭ O'tkazib yuborish";
const BM_CANCEL = '❌ Bekor qilish';
const BM_KEYBOARD = { keyboard: [[{ text: BM_SKIP }, { text: BM_CANCEL }]], resize_keyboard: true };
const BM_KEYBOARD_REQUIRED = { keyboard: [[{ text: BM_CANCEL }]], resize_keyboard: true };
const BM_WIZARD_STEPS = [
    { key: 'username', required: true, q: "Kimni BirMillater qilmoqchisiz? Uning saytdagi username'ini yozing (masalan: <code>aziz</code>)." },
    { key: 'photo', q: "📷 Rasmini yuboring (fayl emas, oddiy rasm sifatida). O'tkazib yuborsangiz, uning profil rasmi ishlatiladi." },
    { key: 'name', q: "Ism familiyasi qanday ko'rinsin? (masalan: <i>Bexruz Ravshanov</i>)" },
    { key: 'title', q: "Lavozimi? (masalan: <i>Hududiy koordinator</i>)" },
    { key: 'region', q: "Qaysi hudud? (masalan: <i>Jizzax viloyati</i>)" },
    { key: 'about', q: "«Men haqimda» matnini yozing — u kim va qayerdan." },
    { key: 'way', q: "«Mening yo'lim» matnini yozing — uning yo'li va maqsadi." },
    { key: 'achievements', q: "Yutuqlari va BirMillat'dagi hissasi (faqat haqiqiy ma'lumot — masalan: qaysi tadbirlarni uyushtirgan, qanday natijalarga erishgan)." },
    { key: 'instagram', q: "Instagram: @nom yoki havola." },
    { key: 'linkedin', q: "LinkedIn havolasi." },
    { key: 'telegram', q: "Telegram: @nom." }
];
const BM_WIZARD_COLUMNS = {
    name: 'display_name', title: 'title', region: 'region', about: 'about', way: 'my_way', achievements: 'achievements',
    instagram: 'instagram', linkedin: 'linkedin', telegram: 'telegram', photo: 'photo_url'
};

async function askBirmillaterWizardStep(chatId, wiz) {
    const step = BM_WIZARD_STEPS[wiz.step];
    await sendTelegramMessageTo(chatId, `<b>${wiz.step + 1}/${BM_WIZARD_STEPS.length}</b>  ${step.q}`,
        step.required ? BM_KEYBOARD_REQUIRED : BM_KEYBOARD);
}

async function startBirmillaterWizard(chatId) {
    const wiz = { step: 0, data: {} };
    adminBmWizards.set(chatId, wiz);
    await sendTelegramMessageTo(chatId, "👥 <b>Yangi BirMillater qo'shamiz.</b> Savollarga birin-ketin javob bering.");
    await askBirmillaterWizardStep(chatId, wiz);
}

async function finishBirmillaterWizard(chatId, wiz) {
    adminBmWizards.delete(chatId);
    const d = wiz.data;
    const existing = await getBirmillaterRow(d.username);
    const provided = Object.keys(BM_WIZARD_COLUMNS).filter(k => d[k] !== undefined);
    if (existing) {
        if (provided.length) {
            await db.execute({
                sql: `UPDATE birmillaters SET ${provided.map(k => BM_WIZARD_COLUMNS[k] + ' = ?').join(', ')}, is_active = 1 WHERE id = ?`,
                args: [...provided.map(k => d[k]), existing.id]
            });
        }
    } else {
        const next = await db.execute(`SELECT COALESCE(MAX(sort_order), 0) + 1 AS n FROM birmillaters`);
        const cols = ['username', ...provided.map(k => BM_WIZARD_COLUMNS[k]), 'sort_order', 'is_active', 'created_at'];
        await db.execute({
            sql: `INSERT INTO birmillaters (${cols.join(', ')}) VALUES (${cols.map(() => '?').join(', ')})`,
            args: [d.username, ...provided.map(k => d[k]), Number(next.rows[0].n), 1, Date.now()]
        });
    }
    const e = escapeHtmlForTelegram;
    const pageUrl = await birmillaterPageUrl(d.username);
    const lines = [
        d.name && `👤 ${e(d.name)}`, d.title && `🏷 ${e(d.title)}`, d.region && `📍 ${e(d.region)}`,
        d.photo && '📷 rasm o\'rnatildi', d.about && '📝 «Men haqimda» yozildi', d.way && '⭐ «Mening yo\'lim» yozildi',
        d.achievements && '🏆 yutuqlari yozildi',
        d.instagram && `Instagram: ${e(d.instagram)}`, d.linkedin && `LinkedIn: ${e(d.linkedin)}`, d.telegram && `Telegram: ${e(d.telegram)}`
    ].filter(Boolean).join('\n');
    await sendTelegramMessageTo(chatId,
        `✅ <b>@${e(d.username)}</b> ${existing ? 'yangilandi' : "BirMillater qilib qo'shildi"}!\n\n${lines || ''}\n\n` +
        `${pageUrl}\n\n` +
        `Keyinroq o'zgartirish: /birmillaters`, { remove_keyboard: true });
}

// Returns true when the message belonged to the wizard.
async function handleBirmillaterWizardMessage(chatId, message) {
    const wiz = adminBmWizards.get(chatId);
    if (!wiz) return false;
    const text = (message.text || '').trim();
    const send = (t) => sendTelegramMessageTo(chatId, t);

    if (text === BM_CANCEL || /^\/(cancel|bekor)(@\w+)?$/i.test(text)) {
        adminBmWizards.delete(chatId);
        await sendTelegramMessageTo(chatId, "Bekor qilindi. Hech narsa saqlanmadi.", { remove_keyboard: true });
        return true;
    }
    if (text.startsWith('/')) { // another command: leave the wizard and let that command run
        adminBmWizards.delete(chatId);
        await sendTelegramMessageTo(chatId, "Savol-javob to'xtatildi.", { remove_keyboard: true });
        return false;
    }

    const step = BM_WIZARD_STEPS[wiz.step];
    const skipped = text === BM_SKIP || text === '-';
    if (skipped && step.required) {
        await send("Bu savolni o'tkazib bo'lmaydi. Username'ni yozing yoki bekor qiling.");
        return true;
    }

    if (!skipped) {
        if (step.key === 'photo') {
            if (!message.photo) {
                await send("Iltimos, rasm yuboring (oddiy rasm sifatida) yoki o'tkazib yuboring.");
                return true;
            }
            try {
                const largest = message.photo[message.photo.length - 1];
                const uploaded = await uploadImage(await downloadTelegramPhotoBuffer(largest.file_id));
                if (!uploaded.ok) {
                    await send(`❌ Rasm yuklanmadi: ${escapeHtmlForTelegram(uploaded.error || 'xatolik')}\nQaytadan yuboring yoki o'tkazib yuboring.`);
                    return true;
                }
                wiz.data.photo = uploaded.url;
            } catch (err) {
                console.error('BirMillater wizard photo error:', err);
                await send("❌ Rasmni saqlab bo'lmadi. Qaytadan yuboring yoki o'tkazib yuboring.");
                return true;
            }
        } else if (!text) {
            await send("Iltimos, matn yozing yoki o'tkazib yuboring.");
            return true;
        } else if (step.key === 'username') {
            const u = await db.execute({ sql: 'SELECT username FROM users WHERE username = ? COLLATE NOCASE LIMIT 1', args: [text.replace(/^@/, '')] });
            if (!u.rows[0]) {
                await send(`❌ «${escapeHtmlForTelegram(text)}» saytda topilmadi. Avval u saytda ro'yxatdan o'tgan bo'lishi kerak. Username'ni qaytadan yozing.`);
                return true;
            }
            wiz.data.username = u.rows[0].username;
        } else if (['instagram', 'linkedin', 'telegram'].includes(step.key)) {
            const link = normalizeBirmillaterSocial(step.key, text);
            if (!link) {
                await send(`❌ Bu ${step.key} havolasiga o'xshamaydi. @nom yoki to'liq havolani yuboring, yoki o'tkazib yuboring.`);
                return true;
            }
            wiz.data[step.key] = link;
        } else {
            const limit = BM_FIELD_LIMITS[step.key];
            if (text.length > limit) {
                await send(`❌ Juda uzun: ${text.length} belgi (ko'pi bilan ${limit}). Qisqartirib qaytadan yuboring.`);
                return true;
            }
            wiz.data[step.key] = text;
        }
    }

    wiz.step += 1;
    if (wiz.step >= BM_WIZARD_STEPS.length) await finishBirmillaterWizard(chatId, wiz);
    else await askBirmillaterWizardStep(chatId, wiz);
    return true;
}

async function handleBirmillaterAdminMessage(chatId, message) {
    const text = (message.text || message.caption || '').trim();
    const send = (t) => sendTelegramMessageTo(chatId, t);
    const esc = escapeHtmlForTelegram;

    if (/^\/addbirmillater(@\w+)?$/i.test(text)) {
        await startBirmillaterWizard(chatId);
        return true;
    }
    if (adminBmWizards.has(chatId) && await handleBirmillaterWizardMessage(chatId, message)) return true;

    // A photo sent after "/bm_photo @username" (and no new command in the caption).
    if (message.photo && adminBmPhotoDrafts.has(chatId) && !text.startsWith('/')) {
        const username = adminBmPhotoDrafts.get(chatId);
        adminBmPhotoDrafts.delete(chatId);
        await saveBirmillaterPhoto(chatId, username, message.photo);
        return true;
    }

    if (/^\/birmillaters(@\w+)?$/i.test(text) || /^\/bm(@\w+)?$/i.test(text)) {
        const r = await db.execute(`${BM_SELECT} ORDER BY b.sort_order ASC, b.id ASC`);
        let list = r.rows.map(b =>
            `${b.is_active ? '✅' : '🙈'} @${esc(b.username)} — ${esc(b.display_name || b.user_name || '')}` +
            `${b.title ? ' · ' + esc(b.title) : ''}${b.region ? ' · ' + esc(b.region) : ''} (tartib: ${b.sort_order})`
        ).join('\n');
        if (!list) list = "Hali birorta BirMillater yo'q.";
        await send(`${birmillaterAdminHelp()}\n\n<b>Hozirgi ro'yxat:</b>\n${list}\n\n${SITE_URL}/birmillaters`);
        return true;
    }

    const m = text.match(/^\/bm_([a-z]+)(?:@\w+)?(?:\s+@?(\S+))?(?:\s+([\s\S]+))?$/i);
    if (!m) return false;
    const action = m[1].toLowerCase();
    const username = m[2];
    const value = (m[3] || '').trim();
    const known = ['add', 'remove', 'hide', 'show', 'photo', 'name', 'title', 'region', 'about', 'way',
        'achievements', 'instagram', 'linkedin', 'telegram', 'order', 'slug'];
    if (!known.includes(action)) return false;
    if (!username) {
        await send(`ℹ️ Foydalanuvchi nomini yozing, masalan: /bm_${action} @username`);
        return true;
    }

    if (action === 'add') {
        const user = await db.execute({ sql: 'SELECT username, name FROM users WHERE username = ? COLLATE NOCASE LIMIT 1', args: [username] });
        if (!user.rows[0]) {
            await send(`❌ @${esc(username)} saytda topilmadi. Avval u saytda ro'yxatdan o'tishi kerak.`);
            return true;
        }
        const exact = user.rows[0].username;
        const exists = await getBirmillaterRow(exact);
        if (exists) {
            await send(`ℹ️ @${esc(exact)} allaqachon ro'yxatda.`);
            return true;
        }
        const next = await db.execute(`SELECT COALESCE(MAX(sort_order), 0) + 1 AS n FROM birmillaters`);
        await db.execute({
            sql: `INSERT INTO birmillaters (username, sort_order, is_active, created_at) VALUES (?, ?, 1, ?)`,
            args: [exact, Number(next.rows[0].n), Date.now()]
        });
        await ensureBirmillaterSlug(exact);
        await send(`✅ @${esc(exact)} BirMillater qilib qo'shildi.\n\nEndi to'ldiring:\n` +
            `/bm_photo @${esc(exact)}\n/bm_title @${esc(exact)} Hududiy koordinator\n/bm_region @${esc(exact)} Jizzax viloyati\n` +
            `/bm_about @${esc(exact)} ...\n/bm_way @${esc(exact)} ...\n\nSahifa: ${await birmillaterPageUrl(exact)}`);
        return true;
    }

    const row = await getBirmillaterRow(username);
    if (!row) {
        await send(`❌ @${esc(username)} BirMillaterlar ro'yxatida yo'q. Avval /bm_add @${esc(username)} yozing.`);
        return true;
    }
    const exact = row.username;
    const done = async (what) => send(`✅ @${esc(exact)}: ${what}\n${await birmillaterPageUrl(exact)}`);

    if (action === 'remove') {
        await db.execute({ sql: 'DELETE FROM birmillaters WHERE id = ?', args: [row.id] });
        await send(`🗑 @${esc(exact)} ro'yxatdan olib tashlandi.`);
        return true;
    }
    if (action === 'hide' || action === 'show') {
        await db.execute({ sql: 'UPDATE birmillaters SET is_active = ? WHERE id = ?', args: [action === 'show' ? 1 : 0, row.id] });
        await done(action === 'show' ? "sahifada ko'rinadi" : 'yashirildi');
        return true;
    }
    if (action === 'photo') {
        if (value === '-') {
            await db.execute({ sql: 'UPDATE birmillaters SET photo_url = NULL WHERE id = ?', args: [row.id] });
            await done("rasm tozalandi (profil rasmi ishlatiladi)");
        } else if (message.photo) {
            await saveBirmillaterPhoto(chatId, exact, message.photo);
        } else {
            adminBmPhotoDrafts.set(chatId, exact);
            await send(`📷 Endi @${esc(exact)} uchun rasmni yuboring (rasm sifatida, fayl emas).`);
        }
        return true;
    }
    if (action === 'order') {
        const n = parseInt(value, 10);
        if (!Number.isInteger(n) || n < 0 || n > 9999) {
            await send(`ℹ️ Tartib raqamini yozing, masalan: /bm_order @${esc(exact)} 1`);
            return true;
        }
        await db.execute({ sql: 'UPDATE birmillaters SET sort_order = ? WHERE id = ?', args: [n, row.id] });
        await done(`tartib raqami ${n}`);
        return true;
    }
    if (!value) {
        await send(`ℹ️ Qiymatni yozing, masalan: /bm_${action} @${esc(exact)} ...  (tozalash uchun: -)`);
        return true;
    }

    if (action === 'slug') {
        // Only for fixing a wrong address: the old link stops working, so use it rarely.
        const wanted = slugifyName(value);
        if (!wanted) {
            await send("❌ Manzil faqat lotin harflari va raqamlardan iborat bo'lishi kerak. Masalan: <code>temurbek-ahmedov</code>");
            return true;
        }
        const taken = await db.execute({ sql: 'SELECT username FROM birmillaters WHERE slug = ? AND id != ? LIMIT 1', args: [wanted, row.id] });
        if (taken.rows.length) {
            await send(`❌ <code>${esc(wanted)}</code> manzili band (@${esc(taken.rows[0].username)}). Boshqa variant yozing.`);
            return true;
        }
        await db.execute({ sql: 'UPDATE birmillaters SET slug = ? WHERE id = ?', args: [wanted, row.id] });
        await done("manzil o'zgartirildi (eski havola ishlamay qoladi)");
        return true;
    }
    const clear = value === '-';
    const textColumns = { name: 'display_name', title: 'title', region: 'region', about: 'about', way: 'my_way', achievements: 'achievements' };
    if (textColumns[action]) {
        if (!clear && value.length > BM_FIELD_LIMITS[action]) {
            await send(`❌ Juda uzun: ${value.length} belgi (ko'pi bilan ${BM_FIELD_LIMITS[action]}).`);
            return true;
        }
        await db.execute({ sql: `UPDATE birmillaters SET ${textColumns[action]} = ? WHERE id = ?`, args: [clear ? null : value, row.id] });
        await done(clear ? 'maydon tozalandi' : 'yangilandi');
        return true;
    }
    // instagram / linkedin / telegram
    let link = null;
    if (!clear) {
        link = normalizeBirmillaterSocial(action, value);
        if (!link) {
            await send(`❌ Bu ${action} havolasiga o'xshamaydi. @nom yoki to'liq havolani yuboring.`);
            return true;
        }
    }
    await db.execute({ sql: `UPDATE birmillaters SET ${action} = ? WHERE id = ?`, args: [link, row.id] });
    await done(clear ? `${action} tozalandi` : `${action}: ${esc(link)}`);
    return true;
}

async function saveBirmillaterPhoto(chatId, username, photoSizes) {
    const send = (t) => sendTelegramMessageTo(chatId, t);
    try {
        const largest = photoSizes[photoSizes.length - 1];
        const buffer = await downloadTelegramPhotoBuffer(largest.file_id);
        const uploaded = await uploadImage(buffer);
        if (!uploaded.ok) {
            await send(`❌ Rasm yuklanmadi: ${escapeHtmlForTelegram(uploaded.error || 'xatolik')}`);
            return;
        }
        await db.execute({ sql: 'UPDATE birmillaters SET photo_url = ? WHERE username = ? COLLATE NOCASE', args: [uploaded.url, username] });
        await send(`✅ @${escapeHtmlForTelegram(username)} rasmi yangilandi.\n${await birmillaterPageUrl(username)}`);
    } catch (err) {
        console.error('saveBirmillaterPhoto error:', err);
        await send('❌ Rasmni saqlab bo\'lmadi. Qaytadan urinib ko\'ring.');
    }
}

// sitemap.xml — submitted to Google Search Console. Lists only public,
// indexable pages: login-gated pages (home, communities, profile, messages...)
// are left out on purpose. Event / volunteer / article detail pages are added
// dynamically from the database. A failing DB query never takes the sitemap
// down: the static pages are always served.
app.get('/sitemap.xml', async (req, res) => {
    try {
        const xmlEscape = s => String(s)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&apos;');
        const isoDay = ms => {
            const d = new Date(Number(ms));
            return Number.isNaN(d.getTime()) ? null : d.toISOString().slice(0, 10);
        };
        const safe = (promise, label) => promise.catch(err => {
            console.error(`sitemap.xml: could not load ${label}:`, err);
            return [];
        });

        const staticPages = [
            '', 'about', 'events', 'volunteer', 'birmillaters', 'articles',
            'contact', 'support', 'privacy'
        ];
        const [events, opportunities, articles, birmillaters] = await Promise.all([
            safe(getApprovedEvents(null), 'events'),
            safe(getVolunteerOpportunities({}), 'volunteer opportunities'),
            safe(listArticles(), 'articles'),
            safe(getActiveBirmillaters(), 'birmillaters')
        ]);

        // lastmod is only written when it is genuinely known (created_at).
        // Google ignores <priority> and <changefreq>, so they are omitted.
        const urls = [
            ...staticPages.map(p => ({ loc: `${SITE_URL}/${p}` })),
            ...events.map(e => ({ loc: `${SITE_URL}/events/${e.id}`, lastmod: isoDay(e.created_at) })),
            ...opportunities.map(o => ({ loc: `${SITE_URL}/volunteer/${o.id}`, lastmod: isoDay(o.created_at) })),
            ...articles.map(a => ({ loc: `${SITE_URL}/articles/${a.id}`, lastmod: isoDay(a.created_at) })),
            ...birmillaters.map(b => ({ loc: `${SITE_URL}/birmillaters/${encodeURIComponent(b.slug || b.username)}`, lastmod: isoDay(b.updated_at || b.created_at) }))
        ];

        const xml = `<?xml version="1.0" encoding="UTF-8"?>\n` +
            `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n` +
            urls.map(u =>
                `  <url><loc>${xmlEscape(u.loc)}</loc>` +
                (u.lastmod ? `<lastmod>${u.lastmod}</lastmod>` : '') +
                `</url>`
            ).join('\n') +
            `\n</urlset>\n`;

        res.set('Cache-Control', 'public, max-age=3600');
        res.type('application/xml').send(xml);
    } catch (err) {
        console.error('sitemap.xml error:', err);
        res.status(500).send('Server error');
    }
});

app.get('/events', (req, res) => {
    res.sendFile(path.join(__dirname, 'events.html'));
});

app.get('/events/create', (req, res) => {
    if (!req.session.userId) return res.redirect('/login');
    res.sendFile(path.join(__dirname, 'event-create.html'));
});

app.get('/events/:id/edit', (req, res) => {
    if (!req.session.userId) return res.redirect('/login');
    res.sendFile(path.join(__dirname, 'event-edit.html'));
});

app.get('/events/:id/scan', (req, res) => {
    if (!req.session.userId) return res.redirect('/login');
    res.sendFile(path.join(__dirname, 'event-scan.html'));
});

// The organizer's certificate editor (upload a design, place the name, pick a font and colour).
// The page itself is generic; every API call it makes checks that the person manages this event.
app.get('/events/:id/certificate', (req, res) => {
    if (!req.session.userId) return res.redirect('/login?next=' + encodeURIComponent(req.originalUrl));
    res.sendFile(path.join(__dirname, 'certificate-editor.html'));
});

app.get('/events/:id', (req, res) => {
    res.sendFile(path.join(__dirname, 'event-detail.html'));
});

app.get('/checkin/:token', (req, res) => {
    if (!req.session.userId) return res.redirect('/login');
    res.sendFile(path.join(__dirname, 'checkin.html'));
});

app.get('/certificates', (req, res) => {
    if (!req.session.userId) return res.redirect('/login');
    res.sendFile(path.join(__dirname, 'certificates.html'));
});

app.get(['/sertifikat', '/sertifikat/:code'], (req, res) => {
    res.set('X-Robots-Tag', 'noindex');
    res.sendFile(path.join(__dirname, 'certificate-verify.html'));
});

app.get('/volunteer', (req, res) => {
    res.sendFile(path.join(__dirname, 'volunteer.html'));
});

app.get('/volunteer/create', (req, res) => {
    if (!req.session.userId) return res.redirect('/login');
    res.sendFile(path.join(__dirname, 'volunteer-create.html'));
});

app.get('/volunteer/:id', (req, res) => {
    res.sendFile(path.join(__dirname, 'volunteer-detail.html'));
});

app.get('/communities', (req, res) => {
    if (!req.session.userId) return res.redirect('/login');
    res.sendFile(path.join(__dirname, 'communities.html'));
});

app.get('/communities/:id', (req, res) => {
    res.sendFile(path.join(__dirname, 'community-chat.html'));
});

app.get('/articles', (req, res) => {
    res.sendFile(path.join(__dirname, 'articles.html'));
});

app.get('/articles/create', (req, res) => {
    if (!req.session.userId) return res.redirect('/login');
    res.sendFile(path.join(__dirname, 'article-create.html'));
});

app.get('/articles/:id', (req, res) => {
    res.sendFile(path.join(__dirname, 'article-detail.html'));
});

// The standalone founders page was folded into /about; keep old links and search results working.
app.get('/founders.html', (req, res) => res.redirect(301, '/about'));

app.get('/profile', (req, res) => {
    if (!req.session.userId) return res.redirect('/login');
    res.sendFile(path.join(__dirname, 'profile.html'));
});

app.get('/u/:username', (req, res) => {
    if (!req.session.userId) return res.redirect('/login');
    res.sendFile(path.join(__dirname, 'view-profile.html'));
});

app.get('/logout', (req, res) => {
    req.session.destroy(() => {
        res.redirect('/');
    });
});

// ---------- Forgot password flow ----------
// Supports both account types: email accounts get a code by email as
// before; phone/Telegram accounts get the code as a Telegram DM from the
// support bot (they never had an email on file to send anything to).
function renderForgotPasswordPage(message, isError = true, method = 'email') {
    const msgClass = isError ? 'error' : 'success';
    const isPhone = method === 'phone';
    return `<!DOCTYPE html><html><head><script src="/theme.js"></script><title>Parolni tiklash - BirMillat</title>
    <link rel="icon" type="image/png" href="/favicon.png">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Sora:wght@600;700;800&family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="/style.css">
    <link rel="stylesheet" href="/mobile.css" media="(max-width: 860px)">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
    <script src="/interactions.js" defer></script>
    <style>.auth-logo { height: 40px; margin-bottom: 1rem; } ${AUTH_LOGO_CSS}</style>
    </head>
    <body class="auth-shell"><div class="auth-card">
        ${AUTH_LOGO_SVG}
        <h2>Parolni tiklash</h2>
        <p style="color:var(--color-text-muted); font-size:0.9rem; margin-bottom:1rem;">Qaysi usulda ro'yxatdan o'tgansiz?</p>
        <div style="display:flex; gap:0.5rem; margin-bottom:1rem;">
            <button type="button" class="mode-btn" data-method="email" id="fpMethodEmailBtn" style="flex:1; padding:0.65rem; border-radius:var(--radius-sm); border:1.5px solid ${!isPhone ? 'var(--color-primary)' : 'var(--color-border)'}; background:${!isPhone ? 'var(--auth-tint)' : 'transparent'}; color:${!isPhone ? 'var(--color-primary)' : 'var(--color-text)'}; font-weight:600; cursor:pointer;">Email</button>
            <button type="button" class="mode-btn" data-method="phone" id="fpMethodPhoneBtn" style="flex:1; padding:0.65rem; border-radius:var(--radius-sm); border:1.5px solid ${isPhone ? 'var(--color-primary)' : 'var(--color-border)'}; background:${isPhone ? 'var(--auth-tint)' : 'transparent'}; color:${isPhone ? 'var(--color-primary)' : 'var(--color-text)'}; font-weight:600; cursor:pointer;">Telefon</button>
        </div>
        ${message ? `<div class="message ${msgClass}">${message}</div>` : ''}
        <form method=post action=/forgot-password>
            <input type=hidden name=regMethod id="fpMethodInput" value="${method}">
            <input type=email name=email id="fpEmailInput" placeholder="Email manzilingiz" style="${isPhone ? 'display:none;' : ''}" ${isPhone ? '' : 'required'}>
            <input type=tel name=phone id="fpPhoneInput" placeholder="+998 90 123 45 67" style="${isPhone ? '' : 'display:none;'}" ${isPhone ? 'required' : ''}>
            ${isPhone ? `<div class="field-hint" style="font-size:0.8rem; color:var(--color-text-muted); margin:-0.4rem 0 0.8rem;">Kod Telegramdagi <strong>@BirMillat_support_bot</strong> orqali yuboriladi — bu botni avval ro'yxatdan o'tishda ulagan bo'lishingiz kerak.</div>` : ''}
            <button type=submit>Kod yuborish</button>
        </form>
        <p><a href=/login style="font-size:0.85rem;">Kirishga qaytish</a></p>
    </div>
    <script>
        const fpEmailBtn = document.getElementById('fpMethodEmailBtn');
        const fpPhoneBtn = document.getElementById('fpMethodPhoneBtn');
        const fpEmailInput = document.getElementById('fpEmailInput');
        const fpPhoneInput = document.getElementById('fpPhoneInput');
        const fpMethodInput = document.getElementById('fpMethodInput');
        function setFpMethod(method) {
            const isPhone = method === 'phone';
            fpMethodInput.value = method;
            fpEmailInput.style.display = isPhone ? 'none' : 'block';
            fpEmailInput.required = !isPhone;
            fpPhoneInput.style.display = isPhone ? 'block' : 'none';
            fpPhoneInput.required = isPhone;
            fpEmailBtn.style.borderColor = !isPhone ? 'var(--color-primary)' : 'var(--color-border)';
            fpEmailBtn.style.background = !isPhone ? 'var(--auth-tint)' : 'transparent';
            fpEmailBtn.style.color = !isPhone ? 'var(--color-primary)' : 'var(--color-text)';
            fpPhoneBtn.style.borderColor = isPhone ? 'var(--color-primary)' : 'var(--color-border)';
            fpPhoneBtn.style.background = isPhone ? 'var(--auth-tint)' : 'transparent';
            fpPhoneBtn.style.color = isPhone ? 'var(--color-primary)' : 'var(--color-text)';
        }
        fpEmailBtn.addEventListener('click', () => setFpMethod('email'));
        fpPhoneBtn.addEventListener('click', () => setFpMethod('phone'));
    </script>
    </body></html>`;
}

function renderResetPasswordPage(identifier, method, message, isError = true) {
    const msgClass = isError ? 'error' : 'success';
    const isPhone = method === 'phone';
    return `<!DOCTYPE html><html><head><script src="/theme.js"></script><title>Yangi parol - BirMillat</title>
    <link rel="icon" type="image/png" href="/favicon.png">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Sora:wght@600;700;800&family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="/style.css">
    <link rel="stylesheet" href="/mobile.css" media="(max-width: 860px)">
    <script src="/interactions.js" defer></script>
    <style>
        .auth-logo { height: 40px; margin-bottom: 1rem; } ${AUTH_LOGO_CSS}
        .code-input { font-size: 1.4rem; letter-spacing: 4px; text-align: center; font-weight: 700; color: var(--color-primary); }
    </style>
    </head>
    <body class="auth-shell"><div class="auth-card">
        ${AUTH_LOGO_SVG}
        <h2>Yangi parol o'rnatish</h2>
        <p style="color:var(--color-text-muted); font-size:0.9rem; margin-bottom:1rem;">${isPhone ? `<strong>${htmlEsc(identifier)}</strong> raqamiga bog'langan Telegram orqali yuborilgan kodni kiriting.` : `<strong>${htmlEsc(identifier)}</strong> manziliga yuborilgan kodni kiriting.`}</p>
        ${message ? `<div class="message ${msgClass}">${message}</div>` : ''}
        <form method=post action=/reset-password>
            <input type=hidden name=email value="${htmlEsc(identifier)}">
            <input type=hidden name=method value="${method}">
            <input name=code class="code-input" placeholder="000000" maxlength=6 inputmode="numeric" required>
            <input type=password name=password placeholder="Yangi parol (kamida 8 belgi)" minlength=8 required>
            <input type=password name=confirmPassword placeholder="Yangi parolni takrorlang" minlength=8 required>
            <button type=submit>Parolni saqlash</button>
        </form>
    </div></body></html>`;
}

app.get('/forgot-password', (req, res) => {
    res.send(renderForgotPasswordPage(''));
});

app.post('/forgot-password', async (req, res) => {
    try {
        const method = req.body.regMethod === 'phone' ? 'phone' : 'email';
        if (rl.hit('forgot-ip', clientIp(req), 20, 60 * 60 * 1000)) {
            return res.status(429).send(renderForgotPasswordPage('Juda ko‘p urinish. Birozdan so‘ng qayta urinib ko‘ring.', true, method));
        }

        if (method === 'phone') {
            const phone = normalizePhone(req.body.phone || '');
            const user = phone ? await getUserByPhone(phone) : null;

            // Same generic message either way — this endpoint shouldn't
            // reveal which phone numbers are registered.
            if (user && user.telegram_chat_id && await codeSendAllowed(phone, 'reset')) {
                const code = await createVerificationCode(phone, 'reset');
                await sendTelegramMessageTo(user.telegram_chat_id,
                    `🔐 <b>BirMillat — parolni tiklash kodi</b>\n\nKodingiz: <b>${code}</b>\n\nBu kod 15 daqiqa amal qiladi. Agar bu so'rovni siz yubormagan bo'lsangiz, xabarni e'tiborsiz qoldiring.`);
            } else if (user && !user.telegram_chat_id) {
                // Registered by phone but somehow never linked (shouldn't
                // normally happen since phone verification links it), or
                // the link was lost. Nothing we can deliver a code to.
                return res.send(renderForgotPasswordPage(
                    'Bu raqam Telegramga ulanmagan. Yordam uchun @BirMillat_support_bot ga yozing.', true, 'phone'));
            }

            return res.send(renderResetPasswordPage(phone, 'phone', 'Agar bu raqam ro‘yxatdan o‘tgan bo‘lsa, Telegram orqali kod yuborildi.', false));
        }

        const email = (req.body.email || '').trim().toLowerCase();
        const user = await getUserByEmail(email);

        // Always show the same message whether or not the email exists,
        // so this endpoint can't be used to check which emails are registered.
        if (user && await codeSendAllowed(email, 'reset')) {
            const code = await createVerificationCode(email, 'reset');
            await sendEmail(email, 'BirMillat — parolni tiklash kodi', verificationEmailHtml(code));
        }

        res.send(renderResetPasswordPage(email, 'email', 'Agar bu email ro‘yxatdan o‘tgan bo‘lsa, kod yuborildi.', false));
    } catch (err) {
        console.error('Forgot password error:', err);
        res.send(renderForgotPasswordPage('Server xatosi, qaytadan urinib ko‘ring', true));
    }
});

app.post('/reset-password', async (req, res) => {
    const method = req.body.method === 'phone' ? 'phone' : 'email';
    try {
        const identifier = method === 'phone'
            ? normalizePhone(req.body.email || '')
            : (req.body.email || '').trim().toLowerCase();
        const { code, password, confirmPassword } = req.body;

        if (typeof password !== 'string' || password.length < 8) {
            return res.send(renderResetPasswordPage(identifier, method, 'Parol kamida 8 belgi bo‘lishi kerak', true));
        }
        if (password !== confirmPassword) {
            return res.send(renderResetPasswordPage(identifier, method, 'Parollar mos kelmadi', true));
        }

        const ip = clientIp(req);
        const WINDOW = 15 * 60 * 1000;
        if (rl.isBlocked('reset-id', identifier, 10, WINDOW) || rl.isBlocked('reset-ip', ip, 40, WINDOW)) {
            return res.status(429).send(renderResetPasswordPage(identifier, method, 'Juda ko‘p urinish. 15 daqiqadan so‘ng qayta urinib ko‘ring.', true));
        }

        const result = await verifyCode(identifier, code, 'reset');
        if (!result.valid) {
            rl.record('reset-id', identifier, WINDOW);
            rl.record('reset-ip', ip, WINDOW);
            return res.send(renderResetPasswordPage(identifier, method, result.reason, true));
        }

        const hashed = await bcrypt.hash(password, 10);
        await updateUserPasswordByIdentifier(method, identifier, hashed);
        // Successfully entering a code sent to this identifier already
        // proves ownership of it — no reason to make them verify again
        // separately afterward. This also unsticks any pre-existing account
        // that predates the deferred-verification registration flow.
        await markUserVerifiedByIdentifier(method, identifier);

        // A new password must also end every session that was opened with the old one.
        const resetUser = method === 'phone' ? await getUserByPhone(identifier) : await getUserByEmail(identifier);
        if (resetUser) await destroyUserSessions(resetUser.id);

        res.send(renderLoginPage('Parolingiz yangilandi. Endi kirishingiz mumkin.', false));
    } catch (err) {
        console.error('Reset password error:', err);
        res.send(renderResetPasswordPage(req.body.email || '', method, 'Server xatosi', true));
    }
});

// API endpoints
// ---------- Public founders page data ----------
// ---------- Volunteer opportunities board ----------
app.get('/api/volunteer', async (req, res) => {
    try {
        const mode = (req.query.mode || '').trim();
        const city = (req.query.city || '').trim();
        const search = (req.query.q || '').trim();
        const opportunities = await getVolunteerOpportunities({
            mode: mode || null, city: city || null, search: search || null
        });
        res.json(opportunities.map(o => ({
            id: o.id, title: o.title, description: o.description, mode: o.mode, city: o.city,
            socialLink: o.social_link, createdAt: o.created_at, responseCount: o.response_count,
            creator: { username: o.creator_username, name: o.creator_name, photoUrl: o.creator_photo }
        })));
    } catch (err) {
        console.error('api/volunteer error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/volunteer/:id', async (req, res) => {
    try {
        const opp = await getVolunteerOpportunityById(req.params.id);
        if (!opp || opp.status !== 'active') return res.status(404).json({ error: 'Topilmadi' });
        const responseCount = await getVolunteerResponseCount(opp.id);
        const hasResponded = req.session.userId ? await hasUserResponded(opp.id, req.session.userId) : false;
        res.json({
            id: opp.id, title: opp.title, description: opp.description, mode: opp.mode, city: opp.city,
            socialLink: opp.social_link, createdAt: opp.created_at, responseCount,
            isCreator: !!req.session.userId && opp.creator_id === req.session.userId, hasResponded,
            creator: { username: opp.creator_username, name: opp.creator_name, photoUrl: opp.creator_photo }
        });
    } catch (err) {
        console.error('api/volunteer/:id error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/volunteer', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const title = (req.body.title || '').trim().slice(0, 150);
        const description = (req.body.description || '').trim().slice(0, 3000);
        const mode = req.body.mode === 'online' ? 'online' : 'offline';
        const city = (req.body.city || '').trim();
        const socialLink = (req.body.socialLink || '').trim();

        if (!title || !description) return res.status(400).json({ error: "Rol nomi va tavsif kerak" });
        if (mode === 'offline' && city && !UZ_REGIONS.includes(city)) {
            return res.status(400).json({ error: "Noto'g'ri viloyat tanlandi" });
        }
        if (socialLink && !/^https?:\/\//i.test(socialLink)) {
            return res.status(400).json({ error: "Havola http:// yoki https:// bilan boshlanishi kerak" });
        }

        const id = await createVolunteerOpportunity({
            creatorId: req.session.userId, title, description, mode,
            city: mode === 'offline' ? city : null, socialLink
        });
        res.status(201).json({ success: true, id });
    } catch (err) {
        console.error('api/volunteer create error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/volunteer/:id/close', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const opp = await getVolunteerOpportunityById(req.params.id);
        if (!opp) return res.status(404).json({ error: 'Topilmadi' });
        if (opp.creator_id !== req.session.userId) return res.status(403).json({ error: "Faqat e'lon muallifi yopa oladi" });
        await setVolunteerOpportunityStatus(opp.id, 'closed');
        res.json({ success: true });
    } catch (err) {
        console.error('api/volunteer/:id/close error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.delete('/api/volunteer/:id', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const opp = await getVolunteerOpportunityById(req.params.id);
        if (!opp) return res.status(404).json({ error: 'Topilmadi' });
        if (opp.creator_id !== req.session.userId) return res.status(403).json({ error: "Faqat e'lon muallifi o'chira oladi" });
        await deleteVolunteerOpportunityCascade(opp.id);
        res.json({ success: true });
    } catch (err) {
        console.error('api/volunteer/:id delete error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/volunteer/:id/respond', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const opp = await getVolunteerOpportunityById(req.params.id);
        if (!opp || opp.status !== 'active') return res.status(404).json({ error: 'Topilmadi' });
        if (opp.creator_id === req.session.userId) {
            return res.status(400).json({ error: "O'z e'loningizga qo'l ko'tara olmaysiz" });
        }
        const message = (req.body.message || '').trim().slice(0, 500);
        await createVolunteerResponse(opp.id, req.session.userId, message);

        const responder = await getUserById(req.session.userId);
        notifyUser(opp.creator_id, {
            type: 'volunteer_response',
            content: `✋ @${responder.username} "${opp.title}" e'loningizga qo'l ko'tardi.`,
            link: `/volunteer/${opp.id}`,
            pushTitle: 'Yangi qiziqish bildirildi'
        });

        res.json({ success: true });
    } catch (err) {
        console.error('api/volunteer/:id/respond error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/volunteer/:id/responses', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const opp = await getVolunteerOpportunityById(req.params.id);
        if (!opp) return res.status(404).json({ error: 'Topilmadi' });
        if (opp.creator_id !== req.session.userId) return res.status(403).json({ error: "Ruxsat yo'q" });
        const responses = await getVolunteerResponses(opp.id);
        res.json(responses.map(r => ({
            id: r.id, message: r.message, createdAt: r.created_at,
            user: { username: r.username, name: r.name, photoUrl: r.photo_url }
        })));
    } catch (err) {
        console.error('api/volunteer/:id/responses error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/founders', async (req, res) => {
    try {
        const founders = await getFounders();
        res.json(founders.map(f => ({
            id: f.id, name: f.name, position: f.position, description: f.description,
            photoUrl: f.photo_url, sortOrder: f.sort_order,
            instagramUrl: f.instagram_url, telegramUrl: f.telegram_url, linkedinUrl: f.linkedin_url
        })));
    } catch (err) {
        console.error('api/founders list error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---------- Public landing-page previews (no login required) ----------
// Both endpoints below are intentionally minimal: communities expose only
// what's already visible on any public listing, and profiles are limited to
// members who explicitly opted in via the "showcase_public" profile setting
// — no username, email, phone, or age is ever included here.
// The Turnstile *site* key is meant to be public (it's embedded in every
// page that shows the widget) — only the *secret* key must stay server-side,
// which it does, in verifyTurnstile(). This just avoids hardcoding the site
// key into every HTML file.
app.get('/api/home-post', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const post = await getLatestActiveHomePost();
        res.json(post ? {
            id: post.id, content: post.content, imageUrl: post.image_url, createdAt: post.created_at
        } : null);
    } catch (err) {
        console.error('api/home-post error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/config/turnstile', (req, res) => {
    res.json({ siteKey: process.env.TURNSTILE_SITE_KEY || null });
});

app.get('/api/public/stats', async (req, res) => {
    try {
        const [userCount, communityCount, eventCount] = await Promise.all([
            db.execute(`SELECT COUNT(*) AS n FROM users`),
            db.execute(`SELECT COUNT(*) AS n FROM communities`),
            db.execute(`SELECT COUNT(*) AS n FROM events WHERE status = 'approved'`)
        ]);
        res.json({
            memberCount: Number(userCount.rows[0].n) || 0,
            communityCount: Number(communityCount.rows[0].n) || 0,
            eventCount: Number(eventCount.rows[0].n) || 0
        });
    } catch (err) {
        console.error('api/public/stats error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/public/communities', async (req, res) => {
    try {
        const communities = await getShowcaseCommunities(6);
        res.json(communities.map(c => ({
            id: c.id,
            name: c.name,
            description: c.description,
            category: c.category,
            imageUrl: c.image_url,
            memberCount: c.member_count
        })));
    } catch (err) {
        console.error('api/public/communities error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/public/profiles', async (req, res) => {
    try {
        const profiles = await getShowcaseProfiles(8);
        res.json(profiles.map(u => ({
            name: u.name,
            bio: u.bio,
            interests: JSON.parse(u.interests || '[]'),
            photoUrl: u.photo_url,
            region: u.region
        })));
    } catch (err) {
        console.error('api/public/profiles error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/founders/manage', (req, res) => {
    res.json({ canManage: isFounderAdmin(req) });
});

function cleanSocialUrl(value) {
    const trimmed = (value || '').trim();
    if (!trimmed) return { ok: true, value: null };
    if (!/^https?:\/\//i.test(trimmed)) return { ok: false };
    return { ok: true, value: trimmed };
}

app.post('/api/founders', upload.single('photo'), async (req, res) => {
    if (!requireFounderAdmin(req, res)) return;
    try {
        const name = (req.body.name || '').trim();
        const position = (req.body.position || '').trim();
        const description = (req.body.description || '').trim();
        const sortOrder = Number.parseInt(req.body.sortOrder, 10) || 0;
        if (!name || !position || !description) return res.status(400).json({ error: 'Ism, lavozim va tavsif kiritilishi kerak' });
        if (!req.file) return res.status(400).json({ error: 'Rasm tanlanmadi' });
        const instagram = cleanSocialUrl(req.body.instagramUrl);
        const telegram = cleanSocialUrl(req.body.telegramUrl);
        const linkedin = cleanSocialUrl(req.body.linkedinUrl);
        if (!instagram.ok || !telegram.ok || !linkedin.ok) {
            return res.status(400).json({ error: 'Ijtimoiy tarmoq havolalari http:// yoki https:// bilan boshlanishi kerak' });
        }
        const uploadResult = await uploadImage(req.file.buffer);
        if (!uploadResult.ok) return res.status(500).json({ error: uploadResult.error });
        const id = await createFounder({
            name, position, description, photoUrl: uploadResult.url, sortOrder,
            instagramUrl: instagram.value, telegramUrl: telegram.value, linkedinUrl: linkedin.value
        });
        res.status(201).json({ success: true, id });
    } catch (err) {
        console.error('api/founders create error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.put('/api/founders/:id', upload.single('photo'), async (req, res) => {
    if (!requireFounderAdmin(req, res)) return;
    try {
        const founder = await getFounderById(req.params.id);
        if (!founder) return res.status(404).json({ error: 'Jamoa a’zosi topilmadi' });
        const name = (req.body.name || '').trim();
        const position = (req.body.position || '').trim();
        const description = (req.body.description || '').trim();
        const sortOrder = Number.parseInt(req.body.sortOrder, 10) || 0;
        if (!name || !position || !description) return res.status(400).json({ error: 'Ism, lavozim va tavsif kiritilishi kerak' });
        const instagram = cleanSocialUrl(req.body.instagramUrl);
        const telegram = cleanSocialUrl(req.body.telegramUrl);
        const linkedin = cleanSocialUrl(req.body.linkedinUrl);
        if (!instagram.ok || !telegram.ok || !linkedin.ok) {
            return res.status(400).json({ error: 'Ijtimoiy tarmoq havolalari http:// yoki https:// bilan boshlanishi kerak' });
        }
        let photoUrl = null;
        if (req.file) {
            const uploadResult = await uploadImage(req.file.buffer);
            if (!uploadResult.ok) return res.status(500).json({ error: uploadResult.error });
            photoUrl = uploadResult.url;
        }
        await updateFounder(req.params.id, {
            name, position, description, photoUrl, sortOrder,
            instagramUrl: instagram.value, telegramUrl: telegram.value, linkedinUrl: linkedin.value
        });
        res.json({ success: true });
    } catch (err) {
        console.error('api/founders update error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.delete('/api/founders/:id', async (req, res) => {
    if (!requireFounderAdmin(req, res)) return;
    try {
        const result = await deleteFounder(req.params.id);
        if (result.rowsAffected === 0) return res.status(404).json({ error: 'Jamoa a’zosi topilmadi' });
        res.json({ success: true });
    } catch (err) {
        console.error('api/founders delete error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---------- Activity badges ----------
// Definitions live here as the single source of truth — label/icon/threshold
// per badge. Recomputed on profile load rather than on every action (simpler
// than hooking into every article/event/message code path, and cheap: a
// handful of COUNT queries). Once earned, a badge is permanent — it's a
// record of what someone has contributed, not a live "currently active" flag.
const BADGE_DEFINITIONS = [
    { key: 'author', icon: '📝', label: 'Muallif', check: (s) => s.articleCount >= 3 },
    { key: 'organizer', icon: '🎪', label: 'Tashkilotchi', check: (s) => s.eventsCreated >= 1 },
    { key: 'volunteer', icon: '🤝', label: 'Volontyor', check: (s) => s.volunteerResponses >= 1 },
    { key: 'social', icon: '💬', label: 'Faol suhbatdosh', check: (s) => s.messagesSent >= 50 },
    { key: 'explorer', icon: '🎫', label: 'Faol qatnashchi', check: (s) => s.eventsJoined >= 3 }
];

async function recomputeBadgesForUser(userId) {
    const [articleCount, eventsCreated, volunteerResponses, dmSent, communitySent, eventsJoined] = await Promise.all([
        db.execute({ sql: 'SELECT COUNT(*) as c FROM articles WHERE author_id = ?', args: [userId] }),
        db.execute({ sql: `SELECT COUNT(*) as c FROM events WHERE creator_id = ? AND status = 'approved'`, args: [userId] }),
        db.execute({ sql: 'SELECT COUNT(*) as c FROM volunteer_responses WHERE user_id = ?', args: [userId] }),
        db.execute({ sql: 'SELECT COUNT(*) as c FROM messages WHERE sender_id = ? AND is_deleted = 0', args: [userId] }),
        db.execute({ sql: 'SELECT COUNT(*) as c FROM community_messages WHERE sender_id = ? AND is_deleted = 0', args: [userId] }),
        db.execute({ sql: 'SELECT COUNT(*) as c FROM event_attendees WHERE user_id = ?', args: [userId] })
    ]);

    const stats = {
        articleCount: articleCount.rows[0].c,
        eventsCreated: eventsCreated.rows[0].c,
        volunteerResponses: volunteerResponses.rows[0].c,
        messagesSent: dmSent.rows[0].c + communitySent.rows[0].c,
        eventsJoined: eventsJoined.rows[0].c
    };

    const now = Date.now();
    for (const def of BADGE_DEFINITIONS) {
        if (def.check(stats)) {
            await db.execute({
                sql: `INSERT INTO user_badges (user_id, badge, earned_at) VALUES (?, ?, ?) ON CONFLICT(user_id, badge) DO NOTHING`,
                args: [userId, def.key, now]
            });
        }
    }
}

async function getBadgesForUser(userId) {
    const result = await db.execute({ sql: 'SELECT badge, earned_at FROM user_badges WHERE user_id = ? ORDER BY earned_at ASC', args: [userId] });
    return result.rows.map(row => {
        const def = BADGE_DEFINITIONS.find(d => d.key === row.badge);
        return def ? { key: def.key, icon: def.icon, label: def.label, earnedAt: row.earned_at } : null;
    }).filter(Boolean);
}

app.get('/api/me', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const user = await getUserById(req.session.userId);
        if (!user) return res.status(401).json({ error: 'Unauthorized' });
        const counts = await getFollowCounts(user.id);
        await recomputeBadgesForUser(user.id);
        const badges = await getBadgesForUser(user.id);
        res.json({
            id: user.id,
            bmId: await ensureBmId(user),
            username: user.username,
            name: user.name,
            bio: user.bio,
            interests: JSON.parse(user.interests || '[]'),
            photoUrl: user.photo_url,
            birthdate: user.birthdate,
            age: calculateAge(user.birthdate),
            region: user.region,
            email: user.email,
            phone: user.phone,
            telegramLinked: !!user.telegram_chat_id,
            showcasePublic: !!user.showcase_public,
            followerCount: counts.followers,
            followingCount: counts.following,
            lookingFor: user.looking_for,
            lookingForUpdatedAt: user.looking_for_updated_at,
            badges
        });
    } catch (err) {
        console.error('api/me error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

const TELEGRAM_BOT_USERNAME = process.env.TELEGRAM_BOT_USERNAME || 'BirMillat_support_bot';

// ---------- Telegram login ("Telegram orqali davom etish") through our support bot ----------
// 1. The website asks for a login request: it gets a secret token (kept in the browser), a 2-digit number and a bot link.
// 2. The person opens the bot (/start login_<token>). If this Telegram is not linked to an account yet, the bot asks them to
//    share their own contact, then links an existing account with that phone number or creates a new one.
// 3. The bot shows THREE numbers. Only the one displayed on the website approves the login. That number match is what stops
//    someone from sending a victim a login link and getting signed in as them: the victim cannot see the attacker's screen.
// 4. The website polls, and once approved the request is consumed exactly once and a normal session is created.
const TG_LOGIN_TTL_MS = 5 * 60 * 1000;
const tgLoginHash = (token) => crypto.createHash('sha256').update(String(token)).digest('hex');

function describeDevice(ua) {
    ua = String(ua || '');
    const os = /Android/i.test(ua) ? 'Android' : /iPhone|iPad|iPod/i.test(ua) ? 'iOS' : /Windows/i.test(ua) ? 'Windows'
        : /Macintosh|Mac OS X/i.test(ua) ? 'macOS' : /Linux/i.test(ua) ? 'Linux' : 'noma’lum qurilma';
    const browser = /Edg\//.test(ua) ? 'Edge' : /OPR\/|Opera/.test(ua) ? 'Opera' : /Firefox\/|FxiOS/.test(ua) ? 'Firefox'
        : /Chrome\/|CriOS/.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'brauzer';
    return browser + ' · ' + os;
}

async function tgLoginFindByToken(token) {
    const r = await db.execute({ sql: 'SELECT * FROM telegram_login_requests WHERE token_hash = ?', args: [tgLoginHash(token)] });
    return r.rows[0] || null;
}
async function tgLoginSetStatus(id, status, fromStatus) {
    return db.execute({
        sql: fromStatus ? 'UPDATE telegram_login_requests SET status = ? WHERE id = ? AND status = ?' : 'UPDATE telegram_login_requests SET status = ? WHERE id = ?',
        args: fromStatus ? [status, id, fromStatus] : [status, id]
    });
}

app.post('/auth/telegram/start', limit('tg-login-start', 12, 10 * 60 * 1000), async (req, res) => {
    try {
        if (!TELEGRAM_BOT_TOKEN) return res.status(503).json({ error: 'Telegram orqali kirish hozircha ishlamayapti.' });
        const now = Date.now();
        await db.execute({ sql: 'DELETE FROM telegram_login_requests WHERE expires_at < ?', args: [now - 60 * 60 * 1000] });
        const token = crypto.randomBytes(18).toString('base64url');
        const id = crypto.randomBytes(8).toString('hex');
        const code = 10 + crypto.randomInt(90);   // 10..99
        await db.execute({
            sql: `INSERT INTO telegram_login_requests (id, token_hash, code, status, device, next_path, created_at, expires_at)
                  VALUES (?, ?, ?, 'pending', ?, ?, ?, ?)`,
            args: [id, tgLoginHash(token), code, describeDevice(req.get('user-agent')), safeNextPath(req.body && req.body.next), now, now + TG_LOGIN_TTL_MS]
        });
        res.json({ token, code, deepLink: `https://t.me/${TELEGRAM_BOT_USERNAME}?start=login_${token}`, expiresInSeconds: TG_LOGIN_TTL_MS / 1000 });
    } catch (err) {
        console.error('telegram login start error:', err);
        res.status(500).json({ error: 'Server xatosi, qaytadan urinib ko‘ring.' });
    }
});

app.post('/auth/telegram/poll', limit('tg-login-poll', 240, 10 * 60 * 1000), async (req, res) => {
    try {
        const token = String((req.body && req.body.token) || '');
        if (token.length < 16 || token.length > 64) return res.json({ status: 'expired' });
        const row = await tgLoginFindByToken(token);
        if (!row || Number(row.expires_at) < Date.now() || row.status === 'used') return res.json({ status: 'expired' });
        if (row.status === 'denied') return res.json({ status: 'denied' });
        if (row.status !== 'approved') return res.json({ status: row.status });   // pending | awaiting_contact | awaiting_match

        // Approved: consume it exactly once, then sign this browser in.
        const claimed = await tgLoginSetStatus(row.id, 'used', 'approved');
        if (!claimed.rowsAffected) return res.json({ status: 'expired' });
        const user = await getUserById(row.user_id);
        if (!user || user.is_blocked) return res.json({ status: 'denied' });
        await establishSession(req, user);
        if (user.lang && SUPPORTED_LANGS.includes(user.lang)) {
            res.cookie('bm_lang', user.lang, { maxAge: 365 * 24 * 60 * 60 * 1000, httpOnly: false, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' });
        }
        res.json({ status: 'approved', redirect: safeNextPath(row.next_path) });
    } catch (err) {
        console.error('telegram login poll error:', err);
        res.status(500).json({ error: 'Server xatosi' });
    }
});

// Bot: /start login_<token>
async function handleTelegramLoginStart(chatId, token) {
    if (rl.hit('tg-login-chat', chatId, 8, 10 * 60 * 1000)) {
        await sendTelegramMessageTo(chatId, '⏳ Juda ko‘p urinish. Birozdan so‘ng qayta urinib ko‘ring.');
        return;
    }
    const row = await tgLoginFindByToken(token);
    if (!row || Number(row.expires_at) < Date.now() || row.status !== 'pending') {
        await sendTelegramMessageTo(chatId, "❌ Kirish so'rovi muddati tugagan yoki allaqachon ishlatilgan. Saytga qaytib, qaytadan urinib ko'ring.");
        return;
    }
    const found = await db.execute({ sql: 'SELECT * FROM users WHERE telegram_chat_id = ?', args: [chatId] });
    if (found.rows[0]) { await tgLoginAskMatch(row, found.rows[0], chatId); return; }

    await db.execute({ sql: "UPDATE telegram_login_requests SET status = 'awaiting_contact', chat_id = ? WHERE id = ?", args: [chatId, row.id] });
    await sendTelegramMessageTo(chatId,
        "👋 Bu Telegram hali BirMillat hisobiga ulanmagan.\n\nMavjud hisobingizga ulanish yoki yangi hisob ochish uchun pastdagi tugma orqali <b>o'zingizning</b> telefon raqamingizni ulashing.",
        { keyboard: [[{ text: '📱 Raqamni ulashish', request_contact: true }]], resize_keyboard: true, one_time_keyboard: true });
}

// Bot: shows three numbers; only the one shown on the website approves the login.
async function tgLoginAskMatch(row, user, chatId) {
    if (user.is_blocked) {
        await tgLoginSetStatus(row.id, 'denied');
        await sendTelegramMessageTo(chatId, '🚫 Hisobingiz bloklangan. Savollar bo‘yicha shu botga yozing.');
        return;
    }
    await db.execute({ sql: "UPDATE telegram_login_requests SET status = 'awaiting_match', chat_id = ?, user_id = ? WHERE id = ?", args: [chatId, user.id, row.id] });
    const code = Number(row.code);
    const options = [code];
    while (options.length < 3) { const n = 10 + crypto.randomInt(90); if (!options.includes(n)) options.push(n); }
    for (let i = options.length - 1; i > 0; i--) { const j = crypto.randomInt(i + 1); [options[i], options[j]] = [options[j], options[i]]; }
    await sendTelegramMessageTo(chatId,
        `🔐 <b>BirMillat'ga kirish</b>\n\nHisob: <b>@${escapeHtmlForTelegram(user.username)}</b>\nQurilma: ${escapeHtmlForTelegram(row.device || '—')}\n\n` +
        `Saytda ko'rsatilgan <b>raqamni</b> tanlang. Agar kirishni siz boshlamagan bo'lsangiz, ❌ tugmasini bosing.`,
        { inline_keyboard: [
            options.map(n => ({ text: String(n), callback_data: `tl:${row.id}:${n}` })),
            [{ text: '❌ Bu men emasman', callback_data: `tl:${row.id}:x` }]
        ] });
}

// Bot: inline-button tap. Returns the small toast text shown to the person.
async function handleTelegramLoginCallback(callbackQuery, chatId, messageId, data) {
    const [, id, pick] = data.split(':');
    const tapper = String((callbackQuery.from && callbackQuery.from.id) || '');
    const r = await db.execute({ sql: 'SELECT * FROM telegram_login_requests WHERE id = ?', args: [String(id || '')] });
    const row = r.rows[0];
    if (!row || row.status !== 'awaiting_match' || String(row.chat_id) !== chatId || tapper !== chatId || Number(row.expires_at) < Date.now()) {
        await editTelegramMessage(chatId, messageId, "⌛ Bu so'rov muddati tugagan yoki allaqachon yakunlangan.");
        return 'Muddati tugagan';
    }
    if (pick === 'x') {
        await tgLoginSetStatus(row.id, 'denied');
        await editTelegramMessage(chatId, messageId, '❌ Bekor qilindi. Hech kim tizimga kirmadi.');
        return 'Bekor qilindi';
    }
    if (Number(pick) === Number(row.code)) {
        const ok = await tgLoginSetStatus(row.id, 'approved', 'awaiting_match');
        if (ok.rowsAffected) await editTelegramMessage(chatId, messageId, '✅ Tasdiqlandi. Saytga qayting — tizimga kirdingiz.');
        return '✅ Tasdiqlandi';
    }
    await tgLoginSetStatus(row.id, 'denied');
    await editTelegramMessage(chatId, messageId, "❌ Noto'g'ri raqam. Xavfsizlik uchun so'rov bekor qilindi. Saytdan qaytadan urinib ko'ring.");
    return 'Noto‘g‘ri raqam';
}

async function tgLoginCreateAccount(from, phone) {
    let base = String((from && (from.username || from.first_name)) || 'user').normalize('NFKD').replace(/[^a-zA-Z0-9_]/g, '').slice(0, 18);
    if (base.length < 3) base = ('user' + base).slice(0, 18);
    let username = base;
    for (let i = 0; i < 12; i++) {
        if (!(await getUserCaseInsensitive(username))) break;
        username = base + crypto.randomInt(1000, 10000);   // at most 22 chars
    }
    // Telegram accounts have no password; this random one is never shown. They can set a new one with "Parolni unutdingizmi?".
    const hash = await bcrypt.hash(crypto.randomBytes(24).toString('hex'), 10);
    const id = await createUserSafely(username, null, phone, hash);
    return getUserById(id);
}

// Bot: the person shared their contact while a login request was waiting for it.
// Returns true when this contact belonged to a login request (so the normal phone-signup code must not run).
async function handleTelegramLoginContact(chatId, message) {
    const r = await db.execute({
        sql: "SELECT * FROM telegram_login_requests WHERE chat_id = ? AND status = 'awaiting_contact' AND expires_at > ? ORDER BY created_at DESC LIMIT 1",
        args: [chatId, Date.now()]
    });
    const row = r.rows[0];
    if (!row) return false;
    const removeKb = { remove_keyboard: true };
    const contact = message.contact;
    // Telegram fills in contact.user_id itself, so a typed or forwarded number cannot pass this check.
    if (!contact.user_id || !message.from || String(contact.user_id) !== String(message.from.id)) {
        await sendTelegramMessageTo(chatId, "❌ Iltimos, pastdagi tugma orqali <b>o'zingizning</b> raqamingizni ulashing (boshqa odamning kontaktini emas).");
        return true;
    }
    const digits = String(contact.phone_number || '').replace(/\D/g, '');
    if (digits.length < 9) {
        await sendTelegramMessageTo(chatId, "❌ Raqamni aniqlab bo'lmadi. Saytdan qaytadan urinib ko'ring.", removeKb);
        await tgLoginSetStatus(row.id, 'denied');
        return true;
    }
    const matches = await db.execute({
        sql: `SELECT * FROM users WHERE phone IS NOT NULL AND length(replace(replace(phone, '+', ''), ' ', '')) >= 9
              AND ? LIKE '%' || replace(replace(phone, '+', ''), ' ', '')`,
        args: [digits]
    });
    let user, note;
    if (matches.rows.length > 1) {
        await tgLoginSetStatus(row.id, 'denied');
        await sendTelegramMessageTo(chatId, "⚠️ Bu raqam bilan bir nechta hisob topildi. Iltimos, shu botga yordam so'rab yozing.", removeKb);
        return true;
    } else if (matches.rows.length === 1) {
        user = matches.rows[0];
        if (user.telegram_chat_id && String(user.telegram_chat_id) !== chatId) {
            await tgLoginSetStatus(row.id, 'denied');
            await sendTelegramMessageTo(chatId, "⚠️ Bu raqamdagi hisob boshqa Telegram akkauntga ulangan. Yordam kerak bo'lsa, shu botga yozing.", removeKb);
            return true;
        }
        await db.execute({ sql: 'UPDATE users SET telegram_chat_id = ? WHERE id = ?', args: [chatId, user.id] });
        note = `✅ Raqam tasdiqlandi. Telegram <b>@${escapeHtmlForTelegram(user.username)}</b> hisobiga ulandi.`;
    } else {
        user = await tgLoginCreateAccount(message.from, '+' + digits);
        note = `✅ Raqam tasdiqlandi. Yangi hisob yaratildi: <b>@${escapeHtmlForTelegram(user.username)}</b>.`;
    }
    await sendTelegramMessageTo(chatId, note, removeKb);
    await tgLoginAskMatch(row, user, chatId);
    return true;
}

const tgUserKey = (req) => String(req.session.userId || clientIp(req));

// ---------- Account deletion ----------
// Shared by the admin tool and the self-service flow below. Public content the person created (articles, events,
// communities, volunteer listings) stays; everything personal is removed.
async function deleteAccountData(user) {
    const id = user.id;
    const tables = [
        { sql: 'DELETE FROM event_attendees WHERE user_id = ?' },
        { sql: 'DELETE FROM event_checkins WHERE user_id = ?' },
        { sql: 'DELETE FROM event_coordinators WHERE user_id = ?' },
        { sql: 'DELETE FROM event_reviews WHERE user_id = ?' },
        { sql: 'DELETE FROM volunteer_responses WHERE user_id = ?' },
        { sql: 'DELETE FROM community_members WHERE user_id = ?' },
        { sql: 'DELETE FROM community_messages WHERE sender_id = ?' },
        { sql: 'DELETE FROM messages WHERE sender_id = ? OR receiver_id = ?', args: [id, id] },
        { sql: 'DELETE FROM article_likes WHERE user_id = ?' },
        { sql: 'DELETE FROM article_reports WHERE reporter_id = ?' },
        { sql: 'DELETE FROM follows WHERE requester_id = ? OR target_id = ?', args: [id, id] },
        { sql: 'DELETE FROM push_subscriptions WHERE user_id = ?' },
        { sql: 'DELETE FROM user_badges WHERE user_id = ?' },
        { sql: 'DELETE FROM notifications WHERE user_id = ?' },
        { sql: 'DELETE FROM achievements WHERE user_id = ?' },
        { sql: 'DELETE FROM certificates WHERE user_id = ?' },
        { sql: 'DELETE FROM community_reads WHERE user_id = ?' },
        { sql: 'DELETE FROM event_team_posts WHERE author_id = ?' },
        { sql: 'DELETE FROM telegram_login_requests WHERE user_id = ?' },
        { sql: 'DELETE FROM account_deletions WHERE user_id = ?' }
    ];
    for (const t of tables) {
        try { await db.execute({ sql: t.sql, args: t.args || [id] }); } catch (e) { console.error(t.sql, e.message); }
    }
    await destroyUserSessions(id);
    await db.execute({ sql: 'DELETE FROM users WHERE id = ?', args: [id] });
}

// ---------- Self-service account deletion ----------
// 1. The person asks for a code (sent by email or Telegram, whichever they have).  2. They enter it.
// 3. The account is scheduled for deletion 48 hours later and can be cancelled until then: from the profile page, from the
//    banner shown on every page, from a link in the email, or from a button in the Telegram message.
// 4. An hourly job (runMaintenance) deletes accounts whose time has come.
const ACCOUNT_DELETE_DELAY_MS = 48 * 60 * 60 * 1000;
const deletionCodeHash = (userId, code) => crypto.createHash('sha256').update(userId + ':' + code).digest('hex');
const formatTashkent = (ms) => new Date(Number(ms)).toLocaleString('en-GB', { timeZone: 'Asia/Tashkent', day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });

function maskEmail(email) {
    const [name, domain] = String(email || '').split('@');
    if (!domain) return '';
    return (name.length <= 2 ? name.slice(0, 1) : name.slice(0, 2)) + '***@' + domain;
}
function accountDeletionEmailHtml(title, bodyHtml) {
    return `<div style="font-family:sans-serif; max-width:460px; margin:0 auto; padding:2rem; background:#FAF7F2;">
        <h2 style="color:#2D1B69;">BirMillat</h2>
        <h3 style="color:#1A1625;">${title}</h3>
        <div style="color:#1A1625; font-size:15px; line-height:1.6;">${bodyHtml}</div>
    </div>`;
}
// Tells the person on every channel they have (email and/or Telegram). Best effort: a failed send never blocks the flow.
async function notifyAccountDeletion(user, { subject, emailBody, telegramText, telegramMarkup }) {
    try { if (user.email) await sendEmail(user.email, subject, accountDeletionEmailHtml(subject, emailBody)); }
    catch (e) { console.error('account deletion email failed:', e.message); }
    try { if (user.telegram_chat_id) await sendTelegramMessageTo(String(user.telegram_chat_id), telegramText, telegramMarkup); }
    catch (e) { console.error('account deletion telegram failed:', e.message); }
}

async function getDeletionRow(userId) {
    const r = await db.execute({ sql: 'SELECT * FROM account_deletions WHERE user_id = ?', args: [userId] });
    return r.rows[0] || null;
}

app.get('/api/account/delete/status', limit('acc-del-status', 120, 10 * 60 * 1000, tgUserKey), async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const user = await getUserById(req.session.userId);
        if (!user) return res.status(401).json({ error: 'Unauthorized' });
        const row = await getDeletionRow(user.id);
        res.set('Cache-Control', 'no-store');
        res.json({
            channels: { email: user.email ? maskEmail(user.email) : null, telegram: !!user.telegram_chat_id },
            scheduledFor: row && row.scheduled_for ? Number(row.scheduled_for) : null
        });
    } catch (err) {
        console.error('account delete status error:', err);
        res.status(500).json({ error: 'Server xatosi' });
    }
});

app.post('/api/account/delete/request-code', limit('acc-del-code', 5, 60 * 60 * 1000, tgUserKey), async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const user = await getUserById(req.session.userId);
        if (!user) return res.status(401).json({ error: 'Unauthorized' });
        const existing = await getDeletionRow(user.id);
        if (existing && existing.scheduled_for) {
            return res.status(409).json({ error: 'Hisobni o‘chirish allaqachon rejalashtirilgan.', scheduledFor: Number(existing.scheduled_for) });
        }
        const channel = String((req.body && req.body.channel) || '');
        if (channel === 'email' ? !user.email : channel === 'telegram' ? !user.telegram_chat_id : true) {
            return res.status(400).json({ error: 'Bu usul mavjud emas.' });
        }
        const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
        await db.execute({
            sql: `INSERT INTO account_deletions (user_id, channel, code_hash, code_expires_at, attempts, requested_at)
                  VALUES (?, ?, ?, ?, 0, ?)
                  ON CONFLICT(user_id) DO UPDATE SET channel = excluded.channel, code_hash = excluded.code_hash,
                      code_expires_at = excluded.code_expires_at, attempts = 0`,
            args: [user.id, channel, deletionCodeHash(user.id, code), Date.now() + 10 * 60 * 1000, Date.now()]
        });
        let sent = false;
        if (channel === 'email') {
            const r = await sendEmail(user.email, 'Hisobni o‘chirish uchun tasdiqlash kodi', accountDeletionEmailHtml('Hisobni o‘chirish',
                `<p>Hisobingizni o‘chirish uchun kod:</p><div style="font-size:32px; font-weight:700; letter-spacing:4px; color:#D64545; margin:1rem 0;">${code}</div>
                 <p style="color:#6B6478; font-size:13px;">Kod 10 daqiqa amal qiladi. Agar buni siz so‘ramagan bo‘lsangiz, hech narsa qilmang va parolingizni almashtiring.</p>`));
            sent = !!(r && r.ok);
        } else {
            const r = await sendTelegramMessageTo(String(user.telegram_chat_id),
                `🗑 <b>Hisobni o'chirish</b>\n\nTasdiqlash kodi: <code>${code}</code>\n\nKod 10 daqiqa amal qiladi. Agar buni siz so'ramagan bo'lsangiz, hech narsa qilmang.`);
            sent = r !== false && !(r && r.ok === false);
        }
        if (!sent) return res.status(502).json({ error: 'Kodni yuborib bo‘lmadi. Birozdan so‘ng qayta urinib ko‘ring.' });
        res.json({ ok: true, channel, expiresInMinutes: 10 });
    } catch (err) {
        console.error('account delete request-code error:', err);
        res.status(500).json({ error: 'Server xatosi' });
    }
});

app.post('/api/account/delete/confirm', limit('acc-del-confirm', 15, 60 * 60 * 1000, tgUserKey), async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const user = await getUserById(req.session.userId);
        if (!user) return res.status(401).json({ error: 'Unauthorized' });
        const row = await getDeletionRow(user.id);
        if (!row || row.scheduled_for || !row.code_hash) return res.status(400).json({ error: 'Avval tasdiqlash kodini so‘rang.' });
        if (Number(row.code_expires_at) < Date.now()) return res.status(400).json({ error: 'Kod muddati tugagan. Yangi kod so‘rang.' });
        if (Number(row.attempts) >= 5) return res.status(429).json({ error: 'Juda ko‘p noto‘g‘ri urinish. Yangi kod so‘rang.' });
        const code = String((req.body && req.body.code) || '').replace(/\D/g, '');
        const a = Buffer.from(deletionCodeHash(user.id, code), 'hex');
        const b = Buffer.from(String(row.code_hash), 'hex');
        if (code.length !== 6 || a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
            await db.execute({ sql: 'UPDATE account_deletions SET attempts = attempts + 1 WHERE user_id = ?', args: [user.id] });
            return res.status(400).json({ error: `Kod noto‘g‘ri. Qolgan urinishlar: ${Math.max(0, 4 - Number(row.attempts))}` });
        }
        const scheduledFor = Date.now() + ACCOUNT_DELETE_DELAY_MS;
        const cancelToken = crypto.randomBytes(16).toString('hex');
        await db.execute({
            sql: 'UPDATE account_deletions SET scheduled_for = ?, cancel_token = ?, code_hash = NULL, code_expires_at = NULL WHERE user_id = ?',
            args: [scheduledFor, cancelToken, user.id]
        });
        const when = formatTashkent(scheduledFor);
        const cancelUrl = `${SITE_URL}/account/delete/cancel?token=${cancelToken}`;
        await notifyAccountDeletion(user, {
            subject: 'Hisobingiz o‘chirish uchun rejalashtirildi',
            emailBody: `<p><b>@${htmlEsc(user.username)}</b> hisobi <b>${when}</b> (Toshkent vaqti) da butunlay o‘chiriladi.</p>
                <p>Fikringiz o‘zgarsa, shu vaqtgacha bekor qilishingiz mumkin:</p>
                <p><a href="${cancelUrl}" style="display:inline-block; padding:12px 22px; background:#FF6B5B; color:#fff; border-radius:999px; text-decoration:none; font-weight:700;">O‘chirishni bekor qilish</a></p>
                <p style="color:#6B6478; font-size:13px;">Agar buni siz qilmagan bo‘lsangiz, yuqoridagi tugma orqali bekor qiling va parolingizni almashtiring.</p>`,
            telegramText: `⚠️ <b>Hisobingiz o'chirish uchun rejalashtirildi</b>\n\n@${escapeHtmlForTelegram(user.username)} hisobi <b>${when}</b> (Toshkent vaqti) da butunlay o'chiriladi.\n\nFikringiz o'zgarsa, shu vaqtgacha bekor qilishingiz mumkin.`,
            telegramMarkup: { inline_keyboard: [[{ text: '❌ O‘chirishni bekor qilish', callback_data: `adc:${cancelToken}` }]] }
        });
        res.json({ ok: true, scheduledFor });
    } catch (err) {
        console.error('account delete confirm error:', err);
        res.status(500).json({ error: 'Server xatosi' });
    }
});

app.post('/api/account/delete/cancel', limit('acc-del-cancel', 20, 60 * 60 * 1000, tgUserKey), async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const user = await getUserById(req.session.userId);
        if (!user) return res.status(401).json({ error: 'Unauthorized' });
        const row = await getDeletionRow(user.id);
        await db.execute({ sql: 'DELETE FROM account_deletions WHERE user_id = ?', args: [user.id] });
        if (row && row.scheduled_for) {
            await notifyAccountDeletion(user, {
                subject: 'Hisobni o‘chirish bekor qilindi',
                emailBody: `<p><b>@${htmlEsc(user.username)}</b> hisobini o‘chirish bekor qilindi. Hisobingiz joyida.</p>`,
                telegramText: `✅ <b>Hisobni o'chirish bekor qilindi.</b> @${escapeHtmlForTelegram(user.username)} hisobingiz joyida.`
            });
        }
        res.json({ ok: true });
    } catch (err) {
        console.error('account delete cancel error:', err);
        res.status(500).json({ error: 'Server xatosi' });
    }
});

// The cancel link from the email. GET only shows a button (so link scanners cannot cancel by accident); POST does it.
function deletionCancelPage(res, { title, message, token, button }) {
    res.set('Cache-Control', 'no-store').send(`<!DOCTYPE html><html lang="uz"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
    <title>${title} — BirMillat</title><script src="/theme.js"></script><link rel="stylesheet" href="/style.css"><link rel="stylesheet" href="/mobile.css" media="(max-width: 860px)"></head>
    <body class="auth-shell"><div class="auth-card"><h2>${title}</h2><p style="color:var(--color-text-muted); line-height:1.6;">${message}</p>
    ${button ? `<form method="post" action="/account/delete/cancel"><input type="hidden" name="token" value="${htmlEsc(token)}"><button type="submit">${button}</button></form>` : '<p><a href="/home">Bosh sahifaga o‘tish</a></p>'}
    </div></body></html>`);
}
app.get('/account/delete/cancel', limit('acc-del-cancel-link', 30, 10 * 60 * 1000), async (req, res) => {
    const token = String(req.query.token || '');
    const r = token.length === 32 ? await db.execute({ sql: 'SELECT user_id, scheduled_for FROM account_deletions WHERE cancel_token = ?', args: [token] }) : { rows: [] };
    if (!r.rows[0]) return deletionCancelPage(res, { title: 'Havola yaroqsiz', message: 'Bu havola eskirgan yoki o‘chirish allaqachon bekor qilingan.' });
    deletionCancelPage(res, { title: 'Hisobni o‘chirishni bekor qilasizmi?', message: `Hisobingiz <b>${formatTashkent(r.rows[0].scheduled_for)}</b> da o‘chirilishi rejalashtirilgan. Bekor qilsangiz, hisobingiz joyida qoladi.`, token, button: 'Ha, bekor qilish' });
});
app.post('/account/delete/cancel', limit('acc-del-cancel-link', 30, 10 * 60 * 1000), async (req, res) => {
    const token = String((req.body && req.body.token) || '');
    const r = token.length === 32 ? await db.execute({ sql: 'SELECT user_id FROM account_deletions WHERE cancel_token = ?', args: [token] }) : { rows: [] };
    if (!r.rows[0]) return deletionCancelPage(res, { title: 'Havola yaroqsiz', message: 'Bu havola eskirgan yoki o‘chirish allaqachon bekor qilingan.' });
    const user = await getUserById(r.rows[0].user_id);
    await db.execute({ sql: 'DELETE FROM account_deletions WHERE user_id = ?', args: [r.rows[0].user_id] });
    if (user) await notifyAccountDeletion(user, {
        subject: 'Hisobni o‘chirish bekor qilindi',
        emailBody: `<p><b>@${htmlEsc(user.username)}</b> hisobini o‘chirish bekor qilindi. Hisobingiz joyida.</p>`,
        telegramText: `✅ <b>Hisobni o'chirish bekor qilindi.</b> @${escapeHtmlForTelegram(user.username)} hisobingiz joyida.`
    });
    deletionCancelPage(res, { title: 'Bekor qilindi', message: 'Hisobni o‘chirish bekor qilindi. Hisobingiz joyida.' });
});

// Bot: the "cancel" button in the Telegram message. Only the account's own linked Telegram can use it.
async function handleAccountDeletionCancelCallback(callbackQuery, chatId, messageId, data) {
    const token = String(data).slice(4);
    const r = await db.execute({ sql: 'SELECT user_id FROM account_deletions WHERE cancel_token = ?', args: [token] });
    const user = r.rows[0] ? await getUserById(r.rows[0].user_id) : null;
    const tapper = String((callbackQuery.from && callbackQuery.from.id) || '');
    if (!user || String(user.telegram_chat_id) !== chatId || tapper !== chatId) {
        await editTelegramMessage(chatId, messageId, 'ℹ️ Bu so‘rov allaqachon bekor qilingan yoki muddati o‘tgan.');
        return 'Topilmadi';
    }
    await db.execute({ sql: 'DELETE FROM account_deletions WHERE user_id = ?', args: [user.id] });
    await editTelegramMessage(chatId, messageId, '✅ Hisobni o‘chirish bekor qilindi. Hisobingiz joyida.');
    return '✅ Bekor qilindi';
}

// Runs from runMaintenance (hourly, and once at startup): deletes accounts whose 48 hours are over.
async function processScheduledDeletions() {
    try {
        const due = await db.execute({ sql: 'SELECT user_id FROM account_deletions WHERE scheduled_for IS NOT NULL AND scheduled_for <= ?', args: [Date.now()] });
        for (const r of due.rows) {
            try {
                const user = await getUserById(r.user_id);
                if (!user) { await db.execute({ sql: 'DELETE FROM account_deletions WHERE user_id = ?', args: [r.user_id] }); continue; }
                await deleteAccountData(user);
                console.log('Account deleted on request (48h elapsed): user', user.id);
                await notifyAccountDeletion(user, {
                    subject: 'Hisobingiz o‘chirildi',
                    emailBody: '<p>So‘rovingiz bo‘yicha BirMillat hisobingiz va unga tegishli shaxsiy ma’lumotlar o‘chirildi. Xayr, yana ko‘rishguncha!</p>',
                    telegramText: "🗑 So'rovingiz bo'yicha BirMillat hisobingiz va unga tegishli shaxsiy ma'lumotlar o'chirildi. Xayr, yana ko'rishguncha!"
                });
            } catch (e) { console.error('scheduled account deletion failed for user', r.user_id, e.message); }
        }
    } catch (err) { console.error('processScheduledDeletions failed (non-fatal):', err.message); }
}


app.post('/api/telegram/link-token', limit('tg-link-token', 10, 10 * 60 * 1000, tgUserKey), async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        // Works for a first link AND for switching to a new Telegram account: whoever opens this
        // link in Telegram and presses Start becomes the profile's Telegram (see linkTelegramByToken).
        const token = await createTelegramLinkToken(req.session.userId);
        res.json({ success: true, deepLink: `https://t.me/${TELEGRAM_BOT_USERNAME}?start=${token}`, expiresInMinutes: 15 });
    } catch (err) {
        console.error('api/telegram/link-token error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// Lets a member disconnect their Telegram (e.g. the old account is lost or they changed it),
// after which they can link a new one.
app.post('/api/telegram/unlink', limit('tg-unlink', 10, 10 * 60 * 1000, tgUserKey), async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        await unlinkTelegramForUser(req.session.userId);
        res.json({ success: true });
    } catch (err) {
        console.error('api/telegram/unlink error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---------- In-app notification bell ----------
app.get('/api/notifications', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const rows = await getUserNotifications(req.session.userId);
        res.json(rows.map(n => ({
            id: n.id, type: n.type, content: n.content, link: n.link,
            isRead: !!n.is_read, createdAt: n.created_at
        })));
    } catch (err) {
        console.error('api/notifications error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/notifications/unread-count', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const count = await getUnreadNotificationCount(req.session.userId);
        res.json({ count });
    } catch (err) {
        console.error('api/notifications/unread-count error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/notifications/read-all', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        await markNotificationsRead(req.session.userId);
        res.json({ success: true });
    } catch (err) {
        console.error('api/notifications/read-all error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---------- Web Push subscription management ----------
app.get('/api/push/vapid-public-key', (req, res) => {
    if (!PUSH_ENABLED) return res.status(503).json({ error: 'Push notifications are not configured', publicKey: null });
    res.json({ publicKey: VAPID_PUBLIC_KEY });
});

app.post('/api/push/subscribe', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const subscription = req.body;
        if (!subscription || !subscription.endpoint || !subscription.keys) {
            return res.status(400).json({ error: 'Invalid subscription' });
        }
        await savePushSubscription(req.session.userId, subscription);
        res.json({ success: true });
    } catch (err) {
        console.error('api/push/subscribe error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/push/unsubscribe', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const { endpoint } = req.body;
        if (endpoint) await deletePushSubscriptionByEndpoint(endpoint);
        res.json({ success: true });
    } catch (err) {
        console.error('api/push/unsubscribe error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/recommendations', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const currentUser = await getUserById(req.session.userId);
        const myInterests = JSON.parse(currentUser.interests || '[]');
        const allOthers = await getAllUsersExcept(currentUser.username);
        const scored = allOthers.map(u => {
            const theirInterests = JSON.parse(u.interests || '[]');
            const common = myInterests.filter(i => theirInterests.includes(i)).length;
            return {
                username: u.username,
                name: u.name,
                bio: u.bio,
                interests: theirInterests,
                photoUrl: u.photo_url,
                age: calculateAge(u.birthdate),
                region: u.region,
                matchScore: common
            };
        }).sort((a, b) => b.matchScore - a.matchScore);
        res.json(scored);
    } catch (err) {
        console.error('api/recommendations error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

const UZ_REGIONS = [
    'Toshkent shahri', 'Toshkent viloyati', 'Andijon', 'Buxoro', "Farg'ona",
    'Jizzax', 'Xorazm', 'Namangan', 'Navoiy', 'Qashqadaryo', 'Samarqand',
    'Sirdaryo', 'Surxondaryo', "Qoraqalpog'iston"
];

// ---------- Image storage: Cloudflare R2 (primary) with freeimage.host fallback ----------
// Set these in Render's Environment tab to turn R2 on. If any is missing, uploads
// keep going to freeimage.host exactly as before, so nothing breaks.
//   R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_BUCKET,
//   R2_PUBLIC_URL  (e.g. https://img.birmillat.uz  - no trailing slash)
const R2_ACCOUNT_ID = (process.env.R2_ACCOUNT_ID || '').trim();
const R2_ACCESS_KEY_ID = (process.env.R2_ACCESS_KEY_ID || '').trim();
const R2_SECRET_ACCESS_KEY = (process.env.R2_SECRET_ACCESS_KEY || '').trim();
const R2_BUCKET = (process.env.R2_BUCKET || '').trim();
const R2_PUBLIC_URL = (process.env.R2_PUBLIC_URL || '').trim().replace(/\/+$/, '');
const R2_ENABLED = !!(R2_ACCOUNT_ID && R2_ACCESS_KEY_ID && R2_SECRET_ACCESS_KEY && R2_BUCKET && R2_PUBLIC_URL);
let r2Client = null;
{
    const missing = [['R2_ACCOUNT_ID', R2_ACCOUNT_ID], ['R2_ACCESS_KEY_ID', R2_ACCESS_KEY_ID], ['R2_SECRET_ACCESS_KEY', R2_SECRET_ACCESS_KEY], ['R2_BUCKET', R2_BUCKET], ['R2_PUBLIC_URL', R2_PUBLIC_URL]].filter(x => !x[1]).map(x => x[0]);
    console.log(missing.length
        ? `Image storage: R2 NOT active, missing: ${missing.join(', ')} (using freeimage.host)`
        : `Image storage: Cloudflare R2 active (bucket "${R2_BUCKET}", public URL ${R2_PUBLIC_URL})`);
}

// Identify the real file type from its first bytes (never trust the user's filename).
function detectImageType(buf) {
    if (!buf || buf.length < 12) return null;
    if (buf[0] === 0xFF && buf[1] === 0xD8 && buf[2] === 0xFF) return { ext: 'jpg', mime: 'image/jpeg' };
    if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4E && buf[3] === 0x47) return { ext: 'png', mime: 'image/png' };
    if (buf.toString('ascii', 0, 4) === 'GIF8') return { ext: 'gif', mime: 'image/gif' };
    if (buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP') return { ext: 'webp', mime: 'image/webp' };
    return null;
}

async function uploadToR2(buffer) {
    const type = detectImageType(buffer);
    if (!type) return { ok: false, error: 'Faqat rasm fayllari qabul qilinadi (JPG, PNG, GIF, WEBP)' };
    if (!r2Client) {
        const { AwsClient } = require('aws4fetch'); // loaded only when R2 is actually configured
        r2Client = new AwsClient({ accessKeyId: R2_ACCESS_KEY_ID, secretAccessKey: R2_SECRET_ACCESS_KEY, service: 's3', region: 'auto' });
    }
    const key = `${new Date().toISOString().slice(0, 7)}/${crypto.randomBytes(16).toString('hex')}.${type.ext}`;
    const res = await r2Client.fetch(`https://${R2_ACCOUNT_ID}.r2.cloudflarestorage.com/${R2_BUCKET}/${key}`, {
        method: 'PUT',
        headers: { 'Content-Type': type.mime, 'Cache-Control': 'public, max-age=31536000, immutable' },
        body: buffer
    });
    if (!res.ok) {
        console.error('R2 upload failed:', res.status, await res.text().catch(() => ''));
        return { ok: false, error: 'Rasmni yuklab bo\u2018lmadi' };
    }
    console.log('Image saved to R2:', key);
    return { ok: true, url: `${R2_PUBLIC_URL}/${key}` };
}

// The one function every upload in the app goes through.
async function uploadImage(buffer) {
    if (!detectImageType(buffer)) return { ok: false, error: 'Faqat rasm fayllari qabul qilinadi (JPG, PNG, GIF, WEBP)' };
    if (R2_ENABLED) {
        try {
            const r = await uploadToR2(buffer);
            if (r.ok) return r;
            if (r.error && r.error.startsWith('Faqat rasm')) return r; // invalid file: don't retry elsewhere
        } catch (err) {
            console.error('R2 upload error, falling back to freeimage.host:', err);
        }
    }
    return uploadToFreeimageHost(buffer);
}

const FREEIMAGE_API_KEY = process.env.FREEIMAGE_API_KEY;

async function uploadToFreeimageHost(buffer) {
    if (!FREEIMAGE_API_KEY) {
        console.error('FREEIMAGE_API_KEY is not set');
        return { ok: false, error: 'Server konfiguratsiyasi xato' };
    }

    const base64Image = buffer.toString('base64');
    const form = new URLSearchParams();
    form.append('key', FREEIMAGE_API_KEY);
    form.append('action', 'upload');
    form.append('source', base64Image);
    form.append('format', 'json');

    const uploadRes = await fetch('https://freeimage.host/api/1/upload', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: form
    });
    const data = await uploadRes.json();

    if (!uploadRes.ok || data.status_code !== 200 || !data.image) {
        console.error('Freeimage upload failed:', data);
        return { ok: false, error: 'Rasmni yuklab bo‘lmadi' };
    }

    return { ok: true, url: data.image.display_url || data.image.url };
}

// ---------- Certificates ----------
async function downloadTelegramPhotoBuffer(fileId) {
    const fileRes = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/getFile?file_id=${fileId}`);
    const fileData = await fileRes.json();
    if (!fileData.ok) throw new Error('getFile failed');
    const fileUrl = `https://api.telegram.org/file/bot${TELEGRAM_BOT_TOKEN}/${fileData.result.file_path}`;
    const imgRes = await fetch(fileUrl);
    return Buffer.from(await imgRes.arrayBuffer());
}

// Prints a recipient's name onto a certificate template. Position is given
// as a percentage of the image's width/height (not pixels) so one template
// config works regardless of the uploaded image's actual resolution. Falls
// back to a smaller font automatically if the name is too wide for a large
// one to fit without running off the edge.
// Plain fixed-size name: the original behaviour, and the fallback if the sized renderer ever fails.
async function drawCertificateNameBasic(image, text, nameXPct, nameYPct, white) {
    const maxWidth = image.bitmap.width * 0.85;
    let font = await Jimp.loadFont(white ? Jimp.FONT_SANS_64_WHITE : Jimp.FONT_SANS_64_BLACK);
    let textWidth = Jimp.measureText(font, text);
    if (textWidth > maxWidth) {
        font = await Jimp.loadFont(white ? Jimp.FONT_SANS_32_WHITE : Jimp.FONT_SANS_32_BLACK);
        textWidth = Jimp.measureText(font, text);
    }
    const textHeight = Jimp.measureTextHeight(font, text, textWidth);
    const x = Math.max(0, (image.bitmap.width * (nameXPct / 100)) - (textWidth / 2));
    const y = Math.max(0, (image.bitmap.height * (nameYPct / 100)) - (textHeight / 2));
    image.print(font, x, y, text);
}

// Sized name: the text is drawn once with the biggest bitmap font on a transparent layer, then scaled so its
// height is sizePct % of the certificate's height (so the same setting looks right on any template resolution),
// and centred on the chosen point. A name that would run past 90 % of the width is shrunk to fit.
async function drawCertificateNameSized(image, text, nameXPct, nameYPct, sizePct, white) {
    const W = image.bitmap.width, H = image.bitmap.height;
    const font = await Jimp.loadFont(white ? Jimp.FONT_SANS_128_WHITE : Jimp.FONT_SANS_128_BLACK);
    const tw = Jimp.measureText(font, text);
    const th = Jimp.measureTextHeight(font, text, tw + 100);
    const pad = 24;
    // The layer starts as fully transparent but already in the text colour, so scaling doesn't leave a grey halo.
    const layer = new Jimp(tw + pad * 2, th + pad * 2, white ? 0xFFFFFF00 : 0x00000000);
    layer.print(font, pad, pad, text);
    let scale = (H * sizePct / 100) / th;
    if (tw * scale > W * 0.9) scale = (W * 0.9) / tw;
    const w = Math.max(1, Math.round(layer.bitmap.width * scale));
    const h = Math.max(1, Math.round(layer.bitmap.height * scale));
    layer.resize(w, h);
    image.composite(layer, Math.round(W * nameXPct / 100 - w / 2), Math.round(H * nameYPct / 100 - h / 2));
}

// ---------- Certificate image rendering ----------
// Two renderers. The canvas one (lib/certificate-render.js) supports any font and colour and is used for every
// design that has a font or a custom colour. The original Jimp one is kept for older designs and as a safety
// net: if the canvas module is missing or fails, the certificate is still produced and delivered.
const certTemplateCache = new Map();   // design URL -> Buffer (the last few, so previews are quick)

async function getCertificateTemplateBuffer(source) {
    if (Buffer.isBuffer(source)) return source;
    const url = String(source);
    if (certTemplateCache.has(url)) {
        const hit = certTemplateCache.get(url);
        certTemplateCache.delete(url); certTemplateCache.set(url, hit);   // mark as most recently used
        return hit;
    }
    const res = await fetch(url, { signal: AbortSignal.timeout(20000) });
    if (!res.ok) throw new Error('template fetch failed: ' + res.status);
    const declared = Number(res.headers.get('content-length') || 0);
    if (declared > 30 * 1024 * 1024) throw new Error('template too large');
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > 30 * 1024 * 1024) throw new Error('template too large');
    certTemplateCache.set(url, buf);
    while (certTemplateCache.size > 3) certTemplateCache.delete(certTemplateCache.keys().next().value);
    return buf;
}

// Only one heavy image job at a time: a big design takes ~150 MB of memory while it is drawn.
let certJobChain = Promise.resolve();
function runCertificateJob(fn) {
    const run = certJobChain.then(() => fn());
    certJobChain = run.catch(() => {});
    return run;
}

// templateSource: an image URL or a Buffer.
// opts: { sizePct, color ('#rrggbb' or the old 'black'/'white'), font (key from lib/certificate-render.js),
//         maxSide (shrink the result, used for previews), jpeg (return a JPEG, used for previews) }
// Returns { buffer, mime }.
async function generateCertificateFile(templateSource, recipientName, nameXPct, nameYPct, code, opts) {
    const o = opts || {};
    const oldStyle = o.color == null || o.color === 'black' || o.color === 'white';
    if (certRender.isAvailable() && (o.font || !oldStyle)) {
        try {
            return await runCertificateJob(async () => {
                const templateBuffer = await getCertificateTemplateBuffer(templateSource);
                return certRender.renderCertificate({
                    templateBuffer, name: recipientName, xPct: nameXPct, yPct: nameYPct, sizePct: o.sizePct,
                    color: o.color, font: o.font || certRender.DEFAULT_FONT, code,
                    maxSide: o.maxSide, jpeg: o.jpeg, jpegQuality: o.jpegQuality
                });
            });
        } catch (e) {
            console.error('Canvas certificate render failed, using the basic renderer instead:', e.message);
        }
    }
    const buffer = await runCertificateJob(() => generateCertificateImageJimp(templateSource, recipientName, nameXPct, nameYPct, code, o));
    return { buffer, mime: 'image/png' };
}

// Same as before for callers that only want the image bytes.
async function generateCertificateImage(templateSource, recipientName, nameXPct, nameYPct, code, opts) {
    return (await generateCertificateFile(templateSource, recipientName, nameXPct, nameYPct, code, opts)).buffer;
}

async function generateCertificateImageJimp(templateSource, recipientName, nameXPct, nameYPct, code, opts) {
    const o = opts || {};
    const image = await Jimp.read(templateSource);
    const white = o.color != null && certRender.isLightColor(o.color);
    const sizePct = Number(o.sizePct) > 0 ? Number(o.sizePct) : null;

    let drawn = false;
    if (sizePct) {
        try { await drawCertificateNameSized(image, recipientName, nameXPct, nameYPct, sizePct, white); drawn = true; }
        catch (e) { console.error('Sized certificate name failed, using the basic style instead:', e.message); }
    }
    if (!drawn) await drawCertificateNameBasic(image, recipientName, nameXPct, nameYPct, white);

    // Verification stamp at the bottom centre, on a translucent white pill so it stays readable on any
    // template colour: "ID: BM-XXXXXXXX | birmillat.uz/sertifikat".
    if (code) {
        const stampFont = await Jimp.loadFont(image.bitmap.width >= 1800 ? Jimp.FONT_SANS_32_BLACK : Jimp.FONT_SANS_16_BLACK);
        const label = `ID: ${code}  |  birmillat.uz/sertifikat`;
        const labelW = Jimp.measureText(stampFont, label);
        const labelH = Jimp.measureTextHeight(stampFont, label, labelW + 20);
        const padX = Math.round(labelH * 0.9), padY = Math.round(labelH * 0.45);
        const pill = new Jimp(labelW + padX * 2, labelH + padY * 2, 0xFFFFFFE0);
        const px = Math.max(0, Math.round((image.bitmap.width - pill.bitmap.width) / 2));
        const py = Math.max(0, Math.round(image.bitmap.height - pill.bitmap.height - image.bitmap.height * 0.03));
        image.composite(pill, px, py);
        image.print(stampFont, px + padX, py + padY, label);
    }
    return image.getBufferAsync(Jimp.MIME_PNG);
}

async function createCertificateTemplate({ name, imageUrl, nameXPct, nameYPct, nameSizePct, nameColor, font, eventId, createdBy, status }) {
    const now = Date.now();
    const result = await db.execute({
        sql: `INSERT INTO certificate_templates
              (name, image_url, name_x_pct, name_y_pct, name_size_pct, name_color, font, event_id, created_by, status, created_at, updated_at)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        args: [name, imageUrl, nameXPct, nameYPct, nameSizePct || null, nameColor || 'black', font || null,
               eventId || null, createdBy || null, status || null, now, now]
    });
    return Number(result.lastInsertRowid);
}

// An event organizer's own design: position, size, colour, font and where it is in the approval flow.
async function saveEventTemplateStyle(id, { nameXPct, nameYPct, nameSizePct, nameColor, font, status }) {
    await db.execute({
        sql: `UPDATE certificate_templates SET name_x_pct = ?, name_y_pct = ?, name_size_pct = ?, name_color = ?, font = ?, status = ?, updated_at = ? WHERE id = ?`,
        args: [nameXPct, nameYPct, nameSizePct, nameColor, font, status, Date.now(), id]
    });
}
async function replaceEventTemplateImage(id, imageUrl) {
    await db.execute({ sql: `UPDATE certificate_templates SET image_url = ?, status = 'draft', updated_at = ? WHERE id = ?`, args: [imageUrl, Date.now(), id] });
}
async function setCertificateTemplateStatus(id, status) {
    await db.execute({ sql: `UPDATE certificate_templates SET status = ?, updated_at = ? WHERE id = ?`, args: [status, Date.now(), id] });
}
async function getEventCertificateTemplate(eventId) {
    const result = await db.execute({ sql: 'SELECT * FROM certificate_templates WHERE event_id = ? ORDER BY id DESC LIMIT 1', args: [eventId] });
    return result.rows[0] || null;
}

async function updateCertificateTemplate(id, { nameXPct, nameYPct, nameSizePct, nameColor }) {
    await db.execute({
        sql: `UPDATE certificate_templates SET name_x_pct = ?, name_y_pct = ?, name_size_pct = ?, name_color = ? WHERE id = ?`,
        args: [nameXPct, nameYPct, nameSizePct || null, nameColor || 'black', id]
    });
}

async function getCertificateTemplates() {
    // The shared library only: designs made by an event's own organizer belong to that event (see getEventCertificateTemplate).
    const result = await db.execute(`SELECT * FROM certificate_templates WHERE event_id IS NULL ORDER BY created_at DESC`);
    return result.rows;
}

async function getCertificateTemplateById(id) {
    const result = await db.execute({ sql: 'SELECT * FROM certificate_templates WHERE id = ?', args: [id] });
    return result.rows[0] || null;
}

// Certificate IDs look like BM-7K3QX9WD. The alphabet skips 0/O/1/I/L so they survive being read aloud or retyped.
const CERT_CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
function generateCertificateCode() {
    const bytes = crypto.randomBytes(8);
    let out = '';
    for (const b of bytes) out += CERT_CODE_ALPHABET[b % CERT_CODE_ALPHABET.length];
    return 'BM-' + out;
}
async function uniqueCertificateCode() {
    for (let i = 0; i < 10; i++) {
        const code = generateCertificateCode();
        const r = await db.execute({ sql: 'SELECT 1 FROM certificates WHERE code = ?', args: [code] });
        if (r.rows.length === 0) return code;
    }
    throw new Error('Could not generate a unique certificate code');
}
// Accepts "bm-7k3qx9wd", " BM-7K3QX9WD " or just "7K3QX9WD"; returns the canonical form or null.
function normalizeCertificateCode(input) {
    let c = String(input || '').trim().toUpperCase().replace(/\s+/g, '');
    if (/^[A-HJKMNP-Z2-9]{8}$/.test(c)) c = 'BM-' + c;
    return /^BM-[A-HJKMNP-Z2-9]{8}$/.test(c) ? c : null;
}

async function recordCertificate({ eventId, userId, templateId, recipientName, imageUrl, deliveredVia, code }) {
    const result = await db.execute({
        sql: `INSERT INTO certificates (event_id, user_id, template_id, recipient_name, image_url, delivered_via, created_at, code)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        args: [eventId, userId, templateId, recipientName, imageUrl, deliveredVia, Date.now(), code]
    });
    return Number(result.lastInsertRowid);
}

async function getCertificatesForUser(userId) {
    const result = await db.execute({
        sql: `SELECT c.*, e.title as event_title, e.event_date as event_date FROM certificates c JOIN events e ON e.id = c.event_id
              WHERE c.user_id = ? ORDER BY c.created_at DESC`,
        args: [userId]
    });
    return result.rows;
}

async function getCertificateByCode(code) {
    const result = await db.execute({
        sql: `SELECT c.*, e.title as event_title, e.event_date as event_date FROM certificates c JOIN events e ON e.id = c.event_id
              WHERE c.code = ? LIMIT 1`,
        args: [code]
    });
    return result.rows[0] || null;
}

// Who checked in, and which of them still has no certificate for this event. Sending only to the
// second group means the command can be run again (e.g. after late scans) without duplicating anyone.
async function getCertificateRecipients(eventId) {
    const checkedIn = await getCheckedInAttendees(eventId);
    const r = await db.execute({ sql: 'SELECT DISTINCT user_id FROM certificates WHERE event_id = ?', args: [eventId] });
    const have = new Set(r.rows.map(x => Number(x.user_id)));
    return { checkedIn, pending: checkedIn.filter(a => !have.has(Number(a.id))) };
}


app.post('/api/profile/photo', upload.single('photo'), async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        if (!req.file) {
            return res.status(400).json({ error: 'Rasm tanlanmadi' });
        }

        const uploadResult = await uploadImage(req.file.buffer);
        if (!uploadResult.ok) {
            return res.status(500).json({ error: uploadResult.error });
        }

        await updateUserPhoto(req.session.userId, uploadResult.url);
        res.json({ success: true, photoUrl: uploadResult.url });
    } catch (err) {
        console.error('api/profile/photo error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---------- Achievements API ----------
app.get('/api/users/:username/achievements', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const user = await getUser(req.params.username);
        if (!user) return res.status(404).json({ error: 'Foydalanuvchi topilmadi' });
        const achievements = await getAchievementsByUserId(user.id);
        res.json(achievements.map(a => ({
            id: a.id,
            title: a.title,
            imageUrl: a.image_url,
            description: a.description,
            achievedDate: a.achieved_date
        })));
    } catch (err) {
        console.error('api/users/:username/achievements error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/achievements', upload.single('image'), async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const { title, description, achievedDate } = req.body;
        if (!title || !title.trim()) {
            return res.status(400).json({ error: 'Sarlavha kerak' });
        }
        if (!req.file) {
            return res.status(400).json({ error: 'Rasm tanlanmadi' });
        }

        const existingCount = await countAchievements(req.session.userId);
        if (existingCount >= MAX_ACHIEVEMENTS_PER_USER) {
            return res.status(400).json({ error: `Maksimal ${MAX_ACHIEVEMENTS_PER_USER} ta yutuq qo'shish mumkin` });
        }

        const uploadResult = await uploadImage(req.file.buffer);
        if (!uploadResult.ok) {
            return res.status(500).json({ error: uploadResult.error });
        }

        const id = await createAchievement(req.session.userId, {
            title: title.trim(),
            imageUrl: uploadResult.url,
            description: (description || '').trim(),
            achievedDate: achievedDate || null
        });

        res.json({ success: true, id, imageUrl: uploadResult.url });
    } catch (err) {
        console.error('api/achievements create error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.delete('/api/achievements/:id', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const success = await deleteAchievement(req.params.id, req.session.userId);
        if (!success) return res.status(404).json({ error: "Yutuq topilmadi" });
        res.json({ success: true });
    } catch (err) {
        console.error('api/achievements delete error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/profile/update', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const { name, bio, interests, birthdate, region, showcasePublic } = req.body;

        if (region && !UZ_REGIONS.includes(region)) {
            return res.status(400).json({ error: "Noto'g'ri viloyat tanlandi" });
        }
        if (birthdate) {
            const parsed = new Date(birthdate);
            if (isNaN(parsed.getTime()) || parsed > new Date()) {
                return res.status(400).json({ error: "Tug'ilgan sana noto'g'ri" });
            }
        }

        const user = await getUserById(req.session.userId);
        // showcasePublic is only sent by the settings toggle itself; any other
        // profile save (name/bio/etc.) should leave the existing choice as-is.
        const nextShowcasePublic = showcasePublic === undefined ? !!user.showcase_public : !!showcasePublic;
        await updateUserProfile(user.username, { name, bio, interests, birthdate, region, showcasePublic: nextShowcasePublic });
        res.json({ success: true });
    } catch (err) {
        console.error('api/profile/update error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

const LOOKING_FOR_COOLDOWN_MS = 7 * 24 * 60 * 60 * 1000;

app.post('/api/profile/looking-for', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const text = (req.body.lookingFor || '').trim();
        if (text.length > 80) return res.status(400).json({ error: "Matn 80 belgidan oshmasligi kerak" });

        const user = await getUserById(req.session.userId);
        const now = Date.now();
        if (user.looking_for_updated_at) {
            const elapsed = now - user.looking_for_updated_at;
            if (elapsed < LOOKING_FOR_COOLDOWN_MS) {
                const daysLeft = Math.ceil((LOOKING_FOR_COOLDOWN_MS - elapsed) / (24 * 60 * 60 * 1000));
                return res.status(429).json({ error: `Buni yana ${daysLeft} kundan so'ng o'zgartira olasiz`, daysLeft });
            }
        }

        await db.execute({
            sql: 'UPDATE users SET looking_for = ?, looking_for_updated_at = ? WHERE id = ?',
            args: [text || null, text ? now : user.looking_for_updated_at, req.session.userId]
        });
        res.json({ success: true, lookingFor: text || null });
    } catch (err) {
        console.error('api/profile/looking-for error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// Add an email to an account that was registered by phone (so email was
// never set). Two steps: request a code to the new address, then confirm it.
app.post('/api/profile/add-email/request', limit('add-email-req', 5, 60 * 60 * 1000, (req) => String(req.session.userId || clientIp(req))), async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const email = (req.body.email || '').trim().toLowerCase();
        if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
            return res.status(400).json({ error: "Email noto'g'ri formatda" });
        }
        const user = await getUserById(req.session.userId);
        if (user.email) return res.status(400).json({ error: "Hisobingizda allaqachon email bor" });

        const existing = await getUserByEmail(email);
        if (existing) return res.status(400).json({ error: 'Bu email allaqachon ishlatilmoqda' });

        if (!(await codeSendAllowed(`add_email:${req.session.userId}:${email}`, 'add_email'))) {
            return res.status(429).json({ error: "Juda ko'p urinish. Birozdan so'ng qayta urinib ko'ring." });
        }
        const code = await createVerificationCode(`add_email:${req.session.userId}:${email}`, 'add_email');
        await sendEmail(email, 'BirMillat — email qo\'shish', verificationEmailHtml(code));
        res.json({ success: true });
    } catch (err) {
        console.error('api/profile/add-email/request error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/profile/add-email/confirm', limit('add-email-confirm', 15, 15 * 60 * 1000, (req) => String(req.session.userId || clientIp(req))), async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const email = (req.body.email || '').trim().toLowerCase();
        const code = (req.body.code || '').trim();
        const user = await getUserById(req.session.userId);
        if (user.email) return res.status(400).json({ error: "Hisobingizda allaqachon email bor" });

        const result = await verifyCode(`add_email:${req.session.userId}:${email}`, code, 'add_email');
        if (!result.valid) return res.status(400).json({ error: result.reason });

        const existing = await getUserByEmail(email);
        if (existing) return res.status(400).json({ error: 'Bu email allaqachon ishlatilmoqda' });

        // Entering a code sent to this address already proves they own it —
        // no reason to also flag them as needing to "verify their email" at
        // the next login. Without this, an account whose is_verified was
        // never set to 1 (e.g. a legacy pre-verification account) would get
        // silently locked out of login the moment it gained an email, since
        // the login page's is_verified check only applies to accounts *with*
        // an email set.
        await db.execute({ sql: 'UPDATE users SET email = ?, is_verified = 1 WHERE id = ?', args: [email, req.session.userId] });
        res.json({ success: true, email });
    } catch (err) {
        console.error('api/profile/add-email/confirm error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/search', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const q = (req.query.q || '').trim();
        const category = (req.query.category || '').trim();
        const currentUser = await getUserById(req.session.userId);

        let rows;
        if (q) {
            rows = await searchUsers(currentUser.username, q);
        } else if (category) {
            rows = await getUsersByCategory(currentUser.username, category);
        } else {
            rows = await getAllUsersExcept(currentUser.username);
        }

        const idDigits = q ? parseBmIdQuery(q) : null;
        const results = rows.map(u => ({
            username: u.username,
            name: u.name,
            bio: u.bio,
            interests: JSON.parse(u.interests || '[]'),
            photoUrl: u.photo_url,
            age: calculateAge(u.birthdate),
            region: u.region,
            bmId: u.bm_id || null,
            matchedById: !!(idDigits && u.bm_id && u.bm_id.startsWith('#BM' + idDigits))
        }));
        res.json(results);
    } catch (err) {
        console.error('api/search error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/users/:username', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const user = await getUser(req.params.username);
        if (!user) return res.status(404).json({ error: 'Foydalanuvchi topilmadi' });

        const counts = await getFollowCounts(user.id);
        const followRow = await getFollowRow(req.session.userId, user.id);
        // From the viewer's point of view: are *they* following this person?
        const followStatus = followRow ? followRow.status : null; // null | 'pending' | 'accepted'
        await recomputeBadgesForUser(user.id);
        const badges = await getBadgesForUser(user.id);

        res.json({
            username: user.username,
            bmId: await ensureBmId(user),
            name: user.name,
            bio: user.bio,
            interests: JSON.parse(user.interests || '[]'),
            photoUrl: user.photo_url,
            age: calculateAge(user.birthdate),
            region: user.region,
            followerCount: counts.followers,
            followingCount: counts.following,
            followStatus,
            lookingFor: user.looking_for,
            badges
        });
    } catch (err) {
        console.error('api/users/:username error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---------- Follow requests ----------
app.post('/api/follow/:username', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const target = await getUser(req.params.username);
        if (!target) return res.status(404).json({ error: 'Foydalanuvchi topilmadi' });
        if (target.id === req.session.userId) return res.status(400).json({ error: "O'zingizni kuzatib bo'lmaydi" });

        const existing = await getFollowRow(req.session.userId, target.id);
        if (existing) {
            return res.json({ status: existing.status }); // already pending or accepted — idempotent
        }

        await createFollowRequest(req.session.userId, target.id);
        const me = await getUserById(req.session.userId);
        notifyUser(target.id, {
            type: 'follow_request',
            content: `@${me.username} sizni kuzatishni so'ramoqda`,
            link: '/profile',
            pushTitle: 'Yangi kuzatish so\'rovi'
        });

        res.json({ status: 'pending' });
    } catch (err) {
        console.error('api/follow error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// Requester cancels their own outstanding request, or unfollows someone
// they're already following — same endpoint, the row is just deleted.
app.post('/api/follow/:username/cancel', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const target = await getUser(req.params.username);
        if (!target) return res.status(404).json({ error: 'Foydalanuvchi topilmadi' });
        const row = await getFollowRow(req.session.userId, target.id);
        if (row) await deleteFollowRow(row.id);
        res.json({ status: null });
    } catch (err) {
        console.error('api/follow/cancel error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/follow-requests', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const rows = await getPendingRequestsForUser(req.session.userId);
        res.json(rows.map(r => ({
            id: r.id, username: r.username, name: r.name, photoUrl: r.photo_url, createdAt: r.created_at
        })));
    } catch (err) {
        console.error('api/follow-requests error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/follow-requests/:id/accept', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const request = await getFollowRequestById(req.params.id);
        if (!request || request.target_id !== req.session.userId) return res.status(404).json({ error: 'Topilmadi' });
        await acceptFollowRequest(request.id);
        const me = await getUserById(req.session.userId);
        notifyUser(request.requester_id, {
            type: 'follow_accept',
            content: `@${me.username} so'rovingizni qabul qildi`,
            link: `/u/${me.username}`,
            pushTitle: 'So\'rov qabul qilindi'
        });
        res.json({ success: true });
    } catch (err) {
        console.error('api/follow-requests/accept error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/follow-requests/:id/decline', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const request = await getFollowRequestById(req.params.id);
        if (!request || request.target_id !== req.session.userId) return res.status(404).json({ error: 'Topilmadi' });
        await deleteFollowRow(request.id);
        res.json({ success: true });
    } catch (err) {
        console.error('api/follow-requests/decline error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/users/:username/followers', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const user = await getUser(req.params.username);
        if (!user) return res.status(404).json({ error: 'Foydalanuvchi topilmadi' });
        const rows = await getFollowersList(user.id);
        res.json(rows.map(r => ({ username: r.username, name: r.name, photoUrl: r.photo_url })));
    } catch (err) {
        console.error('api/users/:username/followers error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/users/:username/following', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const user = await getUser(req.params.username);
        if (!user) return res.status(404).json({ error: 'Foydalanuvchi topilmadi' });
        const rows = await getFollowingList(user.id);
        res.json(rows.map(r => ({ username: r.username, name: r.name, photoUrl: r.photo_url })));
    } catch (err) {
        console.error('api/users/:username/following error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/conversations', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const list = await getConversationList(req.session.userId);
        res.json(list.map(r => ({
            username: r.username,
            name: r.name,
            photoUrl: r.photo_url || null,
            last_message: r.last_message,
            last_time: r.last_time,
            last_sender_id: r.last_sender_id,
            lastIsMine: r.last_sender_id === req.session.userId,
            lastIsDeleted: !!r.last_is_deleted,
            unread: Number(r.unread) || 0,
            online: onlineUsers.has(Number(r.other_id))
        })));
    } catch (err) {
        console.error('api/conversations error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/messages/:username', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const otherUser = await getUser(req.params.username);
        if (!otherUser) return res.status(404).json({ error: 'Foydalanuvchi topilmadi' });

        const rows = await getConversation(req.session.userId, otherUser.id);
        const newlyRead = await markMessagesRead(otherUser.id, req.session.userId);
        if (newlyRead > 0) {
            // Let the other person's open chat turn its ticks into "read"
            const otherSockets = onlineUsers.get(Number(otherUser.id));
            if (otherSockets) {
                const me = await getUserById(req.session.userId);
                if (me) otherSockets.forEach(sid => io.to(sid).emit('messages_read', { byUsername: me.username }));
            }
        }

        res.json({
            otherUser: {
                username: otherUser.username,
                name: otherUser.name,
                photoUrl: otherUser.photo_url || null,
                online: onlineUsers.has(Number(otherUser.id))
            },
            messages: rows.map(m => ({
                id: m.id,
                senderId: m.sender_id,
                content: m.content,
                createdAt: m.created_at,
                isMine: m.sender_id === req.session.userId,
                isDeleted: !!m.is_deleted,
                isRead: !!m.is_read,
                replyTo: m.reply_to_id ? {
                    id: m.reply_to_id,
                    senderId: m.reply_sender_id,
                    content: m.reply_is_deleted ? '' : (m.reply_content || ''),
                    isDeleted: !!m.reply_is_deleted || m.reply_content == null
                } : null
            }))
        });
    } catch (err) {
        console.error('api/messages/:username error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---------- Email sending (Resend) ----------
const RESEND_API_KEY = process.env.RESEND_API_KEY;
// NOTE: until birmillat.uz is verified as a sending domain in Resend, this
// "from" address must stay as onboarding@resend.dev, and Resend will only
// actually deliver to the email address on the Resend account itself.
const EMAIL_FROM = process.env.RESEND_FROM_EMAIL || 'BirMillat <onboarding@resend.dev>';

// The certificate email. The image sits IN the message at full width (never cropped), because mail apps show
// attachments only as small square thumbnails. A button opens the full-resolution file, and the same file is
// also attached.
function certificateEmailHtml({ recipientName, eventTitle, verifyUrl, imageUrl }) {
    const name = htmlEsc(recipientName), title = htmlEsc(eventTitle), img = htmlEsc(imageUrl), verify = htmlEsc(verifyUrl);
    return `<div style="background:#FAF7F2; padding:24px 12px; font-family:Arial,Helvetica,sans-serif;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:640px; margin:0 auto; background:#ffffff; border-radius:14px;">
    <tr><td style="padding:28px 28px 6px;">
      <div style="font-size:13px; font-weight:700; letter-spacing:.1em; color:#2D1B69;">BIRMILLAT</div>
      <h1 style="font-size:22px; line-height:1.3; color:#1A1625; margin:12px 0 8px;">Tabriklaymiz, ${name}!</h1>
      <p style="font-size:15px; line-height:1.55; color:#6B6478; margin:0;">&laquo;${title}&raquo; tadbirida ishtirok etganingiz uchun sertifikatingiz tayyor.</p>
    </td></tr>
    <tr><td style="padding:18px 14px 0;">
      <a href="${img}" target="_blank" style="text-decoration:none;"><img src="${img}" alt="Sertifikat" width="600" style="display:block; width:100%; max-width:600px; height:auto; border:0; border-radius:8px;"></a>
    </td></tr>
    <tr><td style="padding:22px 28px 6px; text-align:center;">
      <a href="${img}" target="_blank" style="display:inline-block; background:#2D1B69; color:#ffffff; text-decoration:none; font-weight:700; font-size:15px; padding:13px 26px; border-radius:10px;">To&lsquo;liq sifatda ochish / yuklab olish</a>
    </td></tr>
    <tr><td style="padding:14px 28px 28px; font-size:13px; line-height:1.6; color:#6B6478; text-align:center;">
      Sertifikat asl sifatida shu xatga ham ilova qilingan.<br>
      Haqiqiyligini tekshirish: <a href="${verify}" style="color:#2D1B69;">${verify}</a>
    </td></tr>
  </table>
</div>`;
}

// A document is sent as-is. (A Telegram "photo" is always shrunk and recompressed.)
async function sendTelegramDocumentTo(chatId, buffer, filename, caption) {
    if (!TELEGRAM_BOT_TOKEN) {
        console.error('TELEGRAM_BOT_TOKEN is not set — cannot send Telegram notification');
        return { ok: false };
    }
    const form = new FormData();
    form.append('chat_id', chatId);
    if (caption) { form.append('caption', caption); form.append('parse_mode', 'HTML'); }
    form.append('document', new Blob([buffer]), filename || 'file');
    const res = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendDocument`, { method: 'POST', body: form });
    return res.json();
}

// Photo = a quick, nicely shown preview; document = the full-quality original. Throws only if BOTH fail.
async function sendCertificateToTelegram(chatId, file, code, caption) {
    const ext = file.mime === 'image/jpeg' ? 'jpg' : 'png';
    const filename = `sertifikat-${code}.${ext}`;
    let photoOk = false, docOk = false;
    if (file.buffer.length < 9 * 1024 * 1024) {   // Telegram refuses photos over 10 MB
        try { const r = await sendTelegramPhotoTo(chatId, file.buffer, filename, caption); photoOk = !!(r && r.ok); }
        catch (e) { console.error('Telegram photo failed:', e.message); }
    }
    try {
        const r = await sendTelegramDocumentTo(chatId, file.buffer, filename, photoOk ? '📎 To‘liq sifatli fayl (saqlab olish uchun)' : caption);
        docOk = !!(r && r.ok);
    } catch (e) { console.error('Telegram document failed:', e.message); }
    if (!photoOk && !docOk) throw new Error('Telegram delivery failed');
}

async function sendEmail(to, subject, html, attachments) {
    if (!RESEND_API_KEY) {
        console.error('RESEND_API_KEY is not set — cannot send email');
        return { ok: false };
    }
    const body = { from: EMAIL_FROM, to, subject, html };
    if (attachments && attachments.length) body.attachments = attachments;
    const res = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
            'Authorization': `Bearer ${RESEND_API_KEY}`,
            'Content-Type': 'application/json'
        },
        body: JSON.stringify(body)
    });
    if (!res.ok) {
        const errText = await res.text();
        console.error('Resend send failed:', res.status, errText);
        return { ok: false };
    }
    return { ok: true };
}

function verificationEmailHtml(code) {
    return `
    <div style="font-family:sans-serif; max-width:420px; margin:0 auto; padding:2rem; background:#FAF7F2;">
        <h2 style="color:#2D1B69;">BirMillat</h2>
        <p style="color:#1A1625; font-size:16px;">Tasdiqlash kodingiz:</p>
        <div style="font-size:32px; font-weight:700; letter-spacing:4px; color:#FF6B5B; margin:1rem 0;">${code}</div>
        <p style="color:#6B6478; font-size:13px;">Bu kod 15 daqiqa davomida amal qiladi. Agar siz bu so'rovni yubormagan bo'lsangiz, bu xabarni e'tiborsiz qoldiring.</p>
    </div>`;
}

// ---------- Telegram bot notifications (reports + contact/ads inquiries) ----------
const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
// Support/admin team Telegram accounts. The FIRST one is the primary admin;
// every account listed here can use the admin commands (/block, /post, ...),
// receives support requests and alerts, and can reply to support threads.
// Each of them must press "Start" in the bot once, otherwise Telegram will not
// let the bot message them.
// Set TELEGRAM_ADMIN_CHAT_IDS on the host (comma-separated) to change them
// without editing code. The first ID must be an account that has pressed Start.
const TELEGRAM_ADMIN_CHAT_IDS = (process.env.TELEGRAM_ADMIN_CHAT_IDS || '9137897392')
    .split(',').map(id => id.trim()).filter(Boolean);
const TELEGRAM_ADMIN_CHAT_ID = TELEGRAM_ADMIN_CHAT_IDS[0];
function isTelegramAdmin(chatId) {
    return TELEGRAM_ADMIN_CHAT_IDS.includes(String(chatId));
}

// In-memory only — fine for this, since it's a single-admin, low-stakes flow:
// worst case if the server restarts mid-draft is the admin just runs /post
// again. chatId -> { step, template, text, imageUrl }
const adminPostDrafts = new Map();

async function sendHomePostPreview(chatId, draft) {
    const preview = `<b>Ko'rib chiqish:</b>\n\n${escapeHtmlForTelegram(draft.text)}\n\n` +
        `Nashr qilish uchun /publish\nBekor qilish uchun /cancel`;
    if (draft.imageUrl) {
        try {
            const imgRes = await fetch(draft.imageUrl);
            const buffer = Buffer.from(await imgRes.arrayBuffer());
            const sent = await sendTelegramPhotoTo(chatId, buffer, 'preview.jpg', preview);
            if (sent && sent.ok) return;
        } catch (e) {
            console.error('Home post preview photo failed:', e);
        }
    }
    await sendTelegramMessageTo(chatId, preview);
}

// Returns true if this message was consumed as part of an in-progress /post
// draft (so the caller should stop processing it any further), false if
// there's no draft in progress and the message should fall through to
// normal admin-command handling.
async function handleAdminPostDraftMessage(chatId, message) {
    const draft = adminPostDrafts.get(chatId);
    if (!draft) return false;

    const text = (message.text || '').trim();

    if (text === '/cancel') {
        adminPostDrafts.delete(chatId);
        await sendTelegramMessageTo(chatId, "❌ Bekor qilindi.", { remove_keyboard: true });
        return true;
    }

    if (draft.step === 'choose_template') {
        if (text === '📝 Faqat matn' || text === '🖼 Rasm bilan') {
            draft.template = text === '🖼 Rasm bilan' ? 'photo' : 'text';
            draft.step = 'awaiting_text';
            await sendTelegramMessageTo(chatId, "Matningizni yuboring:", { remove_keyboard: true });
        } else {
            await sendTelegramMessageTo(chatId, "Iltimos, tugmalardan birini tanlang yoki /cancel yozing.");
        }
        return true;
    }

    if (draft.step === 'awaiting_text') {
        if (!text) {
            await sendTelegramMessageTo(chatId, "Matn kiriting yoki /cancel yozing.");
            return true;
        }
        draft.text = text;
        if (draft.template === 'photo') {
            draft.step = 'awaiting_photo';
            await sendTelegramMessageTo(chatId, "Endi rasmni yuboring:");
        } else {
            draft.step = 'awaiting_confirm';
            await sendHomePostPreview(chatId, draft);
        }
        return true;
    }

    if (draft.step === 'awaiting_photo') {
        if (message.photo && message.photo.length > 0) {
            try {
                const fileId = message.photo[message.photo.length - 1].file_id;
                const fileRes = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/getFile?file_id=${fileId}`);
                const fileData = await fileRes.json();
                if (!fileData.ok) throw new Error('getFile failed');
                const fileUrl = `https://api.telegram.org/file/bot${TELEGRAM_BOT_TOKEN}/${fileData.result.file_path}`;
                const imgRes = await fetch(fileUrl);
                const buffer = Buffer.from(await imgRes.arrayBuffer());
                const uploadResult = await uploadImage(buffer);
                if (!uploadResult.ok) throw new Error(uploadResult.error || 'upload failed');
                draft.imageUrl = uploadResult.url;
                draft.step = 'awaiting_confirm';
                await sendHomePostPreview(chatId, draft);
            } catch (e) {
                console.error('Home post photo handling failed:', e);
                await sendTelegramMessageTo(chatId, "❌ Rasmni qayta ishlashda xatolik. Qaytadan yuboring yoki /cancel yozing.");
            }
        } else {
            await sendTelegramMessageTo(chatId, "Iltimos, rasm yuboring yoki /cancel yozing.");
        }
        return true;
    }

    if (draft.step === 'awaiting_confirm') {
        if (text === '/publish') {
            await deactivateAllHomePosts();
            await createHomePost({ content: draft.text, imageUrl: draft.imageUrl || null });
            adminPostDrafts.delete(chatId);
            await sendTelegramMessageTo(chatId, "✅ E'lon nashr qilindi! Bosh sahifada darhol ko'rinadi.");
            broadcastPush({
                title: '📣 BirMillat e\'lon',
                body: draft.text.length > 120 ? draft.text.slice(0, 117) + '...' : draft.text,
                link: '/home'
            });
        } else {
            await sendTelegramMessageTo(chatId, "Nashr qilish uchun /publish, bekor qilish uchun /cancel deb yozing.");
        }
        return true;
    }

    return false;
}

// ---------- Users: get their own certificates (again and again) from the bot ----------
// A person is identified by the Telegram chat their account is linked to, so only the owner can ever
// receive a certificate. Nothing is "used up": the same file can be requested as often as needed
// (a light per-chat limit just stops accidental spamming).
const certResendHits = new Map();
function certResendRateOk(chatId) {
    const now = Date.now(), windowMs = 10 * 60 * 1000;
    const list = (certResendHits.get(chatId) || []).filter(t => now - t < windowMs);
    if (list.length >= 20) { certResendHits.set(chatId, list); return false; }
    list.push(now); certResendHits.set(chatId, list);
    return true;
}
function fmtCertDate(ms) {
    const d = new Date(Number(ms));
    return String(d.getDate()).padStart(2, '0') + '.' + String(d.getMonth() + 1).padStart(2, '0') + '.' + d.getFullYear();
}

async function deliverUserCertificate(chatId, cert) {
    if (!certResendRateOk(chatId)) {
        await sendTelegramMessageTo(chatId, "⏳ Juda ko'p so'rov yubordingiz. Bir necha daqiqadan so'ng qayta urinib ko'ring.");
        return;
    }
    try {
        const imgRes = await fetch(cert.image_url);
        if (!imgRes.ok) throw new Error('certificate image fetch failed: ' + imgRes.status);
        const buffer = Buffer.from(await imgRes.arrayBuffer());
        const result = await sendTelegramDocumentTo(chatId, buffer, `BirMillat-${cert.code || 'sertifikat'}.png`,
            `🎓 <b>${escapeHtmlForTelegram(cert.event_title)}</b>\n${escapeHtmlForTelegram(cert.recipient_name)}\n` +
            (cert.code ? `ID: <code>${cert.code}</code>\n🔎 ${SITE_URL}/sertifikat/${cert.code}` : ''));
        if (!result.ok) throw new Error('telegram sendDocument failed: ' + JSON.stringify(result));
    } catch (e) {
        console.error('deliverUserCertificate failed:', e);
        await sendTelegramMessageTo(chatId, "❌ Sertifikatni yuborib bo'lmadi. Birozdan so'ng qayta urinib ko'ring yoki shu yerga yozing — jamoamiz yordam beradi.");
    }
}

async function sendUserCertificates(chatId) {
    const user = await getUserByTelegramChatId(chatId);
    if (!user) {
        await sendTelegramMessageTo(chatId,
            "🔗 Sertifikatlaringizni olish uchun avval Telegram'ni hisobingizga ulang.\n\nSaytdagi <b>Profil</b> sahifasiga o'ting va \"Telegram ulash\" tugmasini bosing — sizni shu botga qaytarib yuboradi va avtomatik ulanadi.",
            { inline_keyboard: [[{ text: '⬅️ Bosh menyu', callback_data: 'menu:main' }]] });
        return;
    }
    const certs = (await getCertificatesForUser(user.id)).filter(c => c.image_url);
    if (certs.length === 0) {
        await sendTelegramMessageTo(chatId,
            "🎓 Hozircha sertifikatingiz yo'q.\n\nTadbirda QR-chiptangiz skanerlanib, kirishingiz tasdiqlangandan so'ng sertifikat yuboriladi. Yuborilgach, uni shu yerdan istagan payt qayta olishingiz mumkin.",
            { inline_keyboard: [[{ text: '⬅️ Bosh menyu', callback_data: 'menu:main' }]] });
        return;
    }
    if (certs.length === 1) { await deliverUserCertificate(chatId, certs[0]); return; }
    const rows = certs.slice(0, 10).map(c => ([{ text: `${c.event_title.slice(0, 40)} · ${fmtCertDate(c.created_at)}`, callback_data: `ucert:${c.code}` }]));
    if (certs.length <= 5) rows.push([{ text: '📥 Hammasini yuborish', callback_data: 'ucert:all' }]);
    await sendTelegramMessageTo(chatId, `🎓 <b>Sertifikatlaringiz</b> (${certs.length} ta)\n\nQaysi birini yuboray? Istalgan vaqt qayta olishingiz mumkin.`, { inline_keyboard: rows });
}

async function handleUserCertCallback(chatId, data) {
    const user = await getUserByTelegramChatId(chatId);
    if (!user) { await sendUserCertificates(chatId); return; }
    const certs = await getCertificatesForUser(user.id); // only this person's own certificates are ever looked at
    if (data === 'ucert:all') {
        for (const c of certs.slice(0, 5)) await deliverUserCertificate(chatId, c);
        return;
    }
    const code = normalizeCertificateCode(data.slice('ucert:'.length));
    const cert = code ? certs.find(c => c.code === code) : null;
    if (!cert) { await sendTelegramMessageTo(chatId, "❌ Sertifikat topilmadi."); return; }
    await deliverUserCertificate(chatId, cert);
}

const adminCertDrafts = new Map();

const CERT_DEFAULT_SIZE_PCT = 6.5;

// One message does everything: the live preview picture with the name drawn exactly where it will land,
// and arrow buttons that move it. Every tap redraws the same message.
function certPositionKeyboard(draft) {
    const b = (text, action) => ({ text, callback_data: `cert:pos:${action}` });
    return { inline_keyboard: [
        [b('⏪', 'x-10'), b('◀️', 'x-2'), b('▶️', 'x+2'), b('⏩', 'x+10')],
        [b('⏫', 'y-10'), b('🔼', 'y-2'), b('🔽', 'y+2'), b('⏬', 'y+10')],
        [b('🔠 Kichikroq', 's-'), b('🔡 Kattaroq', 's+'), b('🎯 Markaz', 'cx')],
        [b(`🎨 Rang: ${draft.nameColor === 'white' ? 'oq ⚪' : 'qora ⚫'}`, 'col'), b(draft.longSample ? '📏 Qisqa ism' : '📏 Uzun ism', 'long')],
        [{ text: '✅ Saqlash', callback_data: 'cert:tpl:save' }, { text: '❌ Bekor qilish', callback_data: 'cert:tpl:cancel' }]
    ] };
}

function certPreviewCaption(draft) {
    const n = v => String(Math.round(v * 10) / 10);
    return `<b>${escapeHtmlForTelegram(draft.name)}</b>\n` +
        `📍 Chapdan <b>${n(draft.nameXPct)}%</b> · yuqoridan <b>${n(draft.nameYPct)}%</b>\n` +
        `🔠 Hajm <b>${n(draft.nameSizePct)}</b> · 🎨 <b>${draft.nameColor === 'white' ? 'oq' : 'qora'}</b>\n\n` +
        `⏪◀️▶️⏩ — chapga/o'ngga, ⏫🔼🔽⏬ — yuqoriga/pastga (katta tugma 10%, kichigi 2%).\n` +
        `Rasmdagi ism — haqiqiy natija. "Uzun ism" bilan uzun ismlar sig'ishini tekshiring.\n` +
        `Aniq joyni bilsangiz, <code>50,60</code> kabi yozib yuborishingiz ham mumkin.`;
}

async function renderCertificatePreviewBuffer(draft) {
    const sample = draft.longSample ? "Abdurahmonov Muhammadjon Sherzod o'g'li" : 'Aliyev Vali';
    const full = await generateCertificateImage(draft.baseBuffer || draft.imageUrl, sample, draft.nameXPct, draft.nameYPct, 'BM-7K3QX9WD',
        { sizePct: draft.nameSizePct, color: draft.nameColor });
    const img = await Jimp.read(full);
    if (img.bitmap.width > 1400) img.resize(1400, Jimp.AUTO); // Telegram photos have size limits; the saved template stays full size
    return img.getBufferAsync(Jimp.MIME_JPEG);
}

async function sendCertificatePreview(chatId, draft) {
    try {
        const buffer = await renderCertificatePreviewBuffer(draft);
        await sendTelegramPhotoTo(chatId, buffer, 'preview.jpg', certPreviewCaption(draft), certPositionKeyboard(draft));
    } catch (e) {
        console.error('Certificate preview failed:', e);
        await sendTelegramMessageTo(chatId, "❌ Namuna yaratishda xatolik yuz berdi. Rasmni qaytadan yuboring yoki /cancel.");
        draft.step = 'awaiting_image';
    }
}

// Same true/false "did I consume this message" contract as
// handleAdminPostDraftMessage above, for the parallel /sertifikat_shablon flow.
async function handleAdminCertDraftMessage(chatId, message) {
    const draft = adminCertDrafts.get(chatId);
    if (!draft) return false;

    const text = (message.text || '').trim();

    if (text === '/cancel') {
        adminCertDrafts.delete(chatId);
        await sendTelegramMessageTo(chatId, "❌ Bekor qilindi.");
        return true;
    }

    if (draft.step === 'awaiting_name') {
        if (!text) {
            await sendTelegramMessageTo(chatId, "Shablon nomini matn sifatida yuboring yoki /cancel.");
            return true;
        }
        draft.name = text.slice(0, 80);
        draft.step = 'awaiting_image';
        await sendTelegramMessageTo(chatId,
            "Endi sertifikat fonini yuboring.\n\n💡 Sifat yaxshi bo'lishi uchun rasmni <b>Fayl (Document)</b> sifatida yuboring — oddiy rasmni Telegram siqib yuboradi.");
        return true;
    }

    if (draft.step === 'awaiting_image') {
        const doc = message.document && /^image\//.test(message.document.mime_type || '') ? message.document : null;
        const fileId = doc ? doc.file_id : (message.photo && message.photo.length > 0 ? message.photo[message.photo.length - 1].file_id : null);
        if (fileId) {
            try {
                const buffer = await downloadTelegramPhotoBuffer(fileId);
                const uploadResult = await uploadImage(buffer);
                if (!uploadResult.ok) throw new Error(uploadResult.error || 'upload failed');
                draft.imageUrl = uploadResult.url;
                draft.baseBuffer = buffer;
                draft.nameXPct = 50;
                draft.nameYPct = 50;
                draft.nameSizePct = CERT_DEFAULT_SIZE_PCT;
                draft.nameColor = 'black';
                draft.longSample = false;
                draft.step = 'awaiting_confirm';
                await sendCertificatePreview(chatId, draft);
            } catch (e) {
                console.error('Cert template image handling failed:', e);
                await sendTelegramMessageTo(chatId, "❌ Rasmni qayta ishlashda xatolik (JPG, PNG yoki WEBP bo'lishi kerak). Qaytadan yuboring yoki /cancel.");
            }
        } else {
            await sendTelegramMessageTo(chatId, "Iltimos, rasm yuboring yoki /cancel yozing.");
        }
        return true;
    }

    // While previewing, a typed "x,y" sets an exact position; everything else is done with the buttons.
    if (draft.step === 'awaiting_confirm') {
        const match = text.match(/^(\d{1,3})\s*,\s*(\d{1,3})$/);
        if (match) {
            draft.nameXPct = Math.min(100, parseInt(match[1], 10));
            draft.nameYPct = Math.min(100, parseInt(match[2], 10));
            await sendCertificatePreview(chatId, draft);
        } else {
            await sendTelegramMessageTo(chatId, "Rasm ostidagi tugmalardan foydalaning (⏪◀️▶️⏩ / ⏫🔼🔽⏬), yoki aniq joy uchun <code>50,60</code> kabi yuboring. Bekor qilish: /cancel.");
        }
        return true;
    }

    return false;
}

// Best-effort match: an organizer's custom registration question like
// "To'liq ism sharifingiz" gets used as the certificate name if answered;
// otherwise we fall back to the person's site display name.
function pickCertificateRecipientName(attendee, registrationQuestions) {
    // 1) the full name typed at registration (mandatory since this was added)
    if (attendee.full_name && attendee.full_name.trim()) return attendee.full_name.trim();
    // 2) older registrations: an organizer's own "full name" question, if it was answered
    if (attendee.answers && registrationQuestions && registrationQuestions.length) {
        const nameQuestion = registrationQuestions.find(q => /ism|fio|f\.i\.o|name/i.test(q.label));
        if (nameQuestion) {
            const answer = attendee.answers[nameQuestion.id];
            if (answer && answer.trim()) return answer.trim();
        }
    }
    // 3) last resort: the profile display name
    return attendee.name || attendee.username;
}

// All the certificate-related inline-keyboard button taps, kept in one place
// since they're a multi-step flow (pick event -> pick template -> confirm ->
// send) that's easier to follow as a single function than scattered inline
// in the webhook handler.
async function handleCertCallback(chatId, messageId, data) {
    if (data === 'cert:tpl:save') {
        const draft = adminCertDrafts.get(chatId);
        if (!draft) return;
        const style = { nameXPct: draft.nameXPct, nameYPct: draft.nameYPct, nameSizePct: draft.nameSizePct, nameColor: draft.nameColor };
        if (draft.editingId) {
            await updateCertificateTemplate(draft.editingId, style);
            adminCertDrafts.delete(chatId);
            await sendTelegramMessageTo(chatId, `✅ "${escapeHtmlForTelegram(draft.name)}" shabloni yangilandi.`);
        } else {
            await createCertificateTemplate({ name: draft.name, imageUrl: draft.imageUrl, ...style });
            adminCertDrafts.delete(chatId);
            await sendTelegramMessageTo(chatId, `✅ "${escapeHtmlForTelegram(draft.name)}" shabloni saqlandi. Endi /sertifikat orqali foydalanishingiz mumkin.`);
        }
        return;
    }

    // Arrow / size / colour buttons under the preview: change one thing, redraw the same message.
    if (data.startsWith('cert:pos:')) {
        const draft = adminCertDrafts.get(chatId);
        if (!draft || !draft.imageUrl) {
            await sendTelegramMessageTo(chatId, "Bu sessiya tugagan. /sertifikat_shablon (yangi) yoki /sertifikat_sozla (mavjudini sozlash) dan qaytadan boshlang.");
            return;
        }
        const action = data.slice('cert:pos:'.length);
        const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));
        const round1 = v => Math.round(v * 10) / 10;
        const move = action.match(/^([xy])([+-]\d+)$/);
        if (move) {
            const key = move[1] === 'x' ? 'nameXPct' : 'nameYPct';
            draft[key] = clamp(round1(draft[key] + parseInt(move[2], 10)), 0, 100);
        } else if (action === 's+') draft.nameSizePct = clamp(round1(draft.nameSizePct + 0.5), 2, 20);
        else if (action === 's-') draft.nameSizePct = clamp(round1(draft.nameSizePct - 0.5), 2, 20);
        else if (action === 'cx') draft.nameXPct = 50;
        else if (action === 'col') draft.nameColor = draft.nameColor === 'white' ? 'black' : 'white';
        else if (action === 'long') draft.longSample = !draft.longSample;
        try {
            const buffer = await renderCertificatePreviewBuffer(draft);
            await editTelegramPhoto(chatId, messageId, buffer, certPreviewCaption(draft), certPositionKeyboard(draft));
        } catch (e) {
            console.error('Certificate preview update failed:', e);
            await sendTelegramMessageTo(chatId, "❌ Namunani yangilab bo'lmadi. Qaytadan urinib ko'ring.");
        }
        return;
    }

    // /sertifikat_sozla: re-open an existing template in the same visual editor.
    if (data.startsWith('cert:edit:')) {
        const tpl = await getCertificateTemplateById(data.slice('cert:edit:'.length));
        if (!tpl) { await editTelegramMessage(chatId, messageId, "❌ Shablon topilmadi."); return; }
        try {
            const imgRes = await fetch(tpl.image_url);
            if (!imgRes.ok) throw new Error('template image fetch failed: ' + imgRes.status);
            const draft = {
                step: 'awaiting_confirm', editingId: tpl.id, name: tpl.name, imageUrl: tpl.image_url,
                baseBuffer: Buffer.from(await imgRes.arrayBuffer()),
                nameXPct: tpl.name_x_pct, nameYPct: tpl.name_y_pct,
                nameSizePct: tpl.name_size_pct || CERT_DEFAULT_SIZE_PCT, nameColor: tpl.name_color || 'black', longSample: false
            };
            adminCertDrafts.set(chatId, draft);
            await editTelegramMessage(chatId, messageId, `"${escapeHtmlForTelegram(tpl.name)}" sozlanmoqda...`);
            await sendCertificatePreview(chatId, draft);
        } catch (e) {
            console.error('cert:edit failed:', e);
            await sendTelegramMessageTo(chatId, "❌ Shablon rasmini yuklab bo'lmadi.");
        }
        return;
    }

    if (data === 'cert:tpl:cancel') {
        adminCertDrafts.delete(chatId);
        await sendTelegramMessageTo(chatId, "❌ Bekor qilindi.");
        return;
    }

    if (data === 'cert:cancel') {
        await editTelegramMessage(chatId, messageId, "❌ Bekor qilindi.");
        return;
    }

    if (data.startsWith('cert:ev:')) {
        const eventId = data.slice('cert:ev:'.length);
        const event = await getEventById(eventId);
        if (!event) { await editTelegramMessage(chatId, messageId, "❌ Tadbir topilmadi."); return; }
        const { checkedIn, pending } = await getCertificateRecipients(eventId);
        if (checkedIn.length === 0) {
            const st = await db.execute({
                sql: `SELECT (SELECT COUNT(*) FROM event_attendees WHERE event_id = ?) AS registered,
                             (SELECT COUNT(*) FROM event_checkins WHERE event_id = ?) AS tickets`,
                args: [eventId, eventId]
            });
            const reg = st.rows[0] ? Number(st.rows[0].registered) : 0, tix = st.rows[0] ? Number(st.rows[0].tickets) : 0;
            await editTelegramMessage(chatId, messageId,
                `"${escapeHtmlForTelegram(event.title)}" (ID ${event.id}) tadbirida hali hech kim check-in qilmagan.\n\n` +
                `📋 Ro'yxatdan o'tgan: <b>${reg}</b> · 🎫 QR chipta: <b>${tix}</b> · ✅ Kirgan: <b>0</b>\n\n` +
                `Ehtimoliy sabablar:\n` +
                `• Boshqa tadbir tanlangan bo'lishi mumkin — /sertifikat ro'yxatidagi ✅ sonlarga qarang.\n` +
                `• QR kod telefon kamerasi bilan ochilgan bo'lsa, ochilgan sahifadagi <b>"Kirishga ruxsat berish"</b> tugmasi bosilishi kerak. Eng oson yo'l: tadbir sahifasi → "Chiptalarni skanerlash".\n` +
                `• Tadbir boshlanganidan 24 soat o'tgach skanerlash yopiladi.`);
            return;
        }
        if (pending.length === 0) {
            await editTelegramMessage(chatId, messageId, `"${event.title}" — check-in qilgan ${checkedIn.length} kishining hammasi sertifikat olgan ✅\n\nYangi check-in bo'lsa, keyinroq /sertifikat ni qayta bosing.`);
            return;
        }
        const templates = await getCertificateTemplates();
        // The organizer's own design (if they finished it and sent it for approval) comes first.
        const eventTpl = await getEventCertificateTemplate(eventId);
        const eventTemplateButtons = (eventTpl && eventTpl.status === 'submitted')
            ? [[{ text: `⭐ ${eventTpl.name}`.slice(0, 60), callback_data: `cert:tpl_select:${eventId}:${eventTpl.id}` }]]
            : [];
        await editTelegramMessage(chatId, messageId,
            `"${event.title}" — check-in qilgan ${checkedIn.length} kishi, ulardan ${checkedIn.length - pending.length} tasi sertifikat olgan.\nYangi sertifikat: ${pending.length} ta.\n\nQaysi shablonni ishlatamiz?`,
            { inline_keyboard: [
                ...eventTemplateButtons,
                ...templates.map(t => ([{ text: t.name, callback_data: `cert:tpl_select:${eventId}:${t.id}` }])),
                [{ text: '❌ Bekor qilish', callback_data: 'cert:cancel' }]
            ] });
        return;
    }

    if (data.startsWith('cert:tpl_select:')) {
        const [, , eventId, templateId] = data.split(':');
        const event = await getEventById(eventId);
        const template = await getCertificateTemplateById(templateId);
        if (!event || !template) { await editTelegramMessage(chatId, messageId, "❌ Topilmadi."); return; }
        const { checkedIn, pending } = await getCertificateRecipients(eventId);
        if (checkedIn.length === 0) {
            await editTelegramMessage(chatId, messageId, `"${event.title}" tadbirida hali hech kim check-in qilmagan — faqat kelganlar sertifikat oladi.`);
            return;
        }
        if (pending.length === 0) {
            await editTelegramMessage(chatId, messageId, `"${escapeHtmlForTelegram(event.title)}" — hammaga sertifikat allaqachon yuborilgan ✅`);
            return;
        }
        const noName = pending.filter(a => !a.full_name).length;
        await editTelegramMessage(chatId, messageId,
            `"${event.title}" — ${pending.length} kishiga "${template.name}" sertifikati yuborilsinmi?\n\n` +
            `(Faqat tadbirga kelib, tasdiqlangan va hali sertifikat olmagan ishtirokchilar hisobga olinadi.)` +
            (noName ? `\n\n⚠️ ${noName} kishi ro'yxatdan o'tishda to'liq ism kiritmagan — ularga profil ismi yoziladi.` : ''),
            { inline_keyboard: [
                [{ text: '✅ Ha, yuborish', callback_data: `cert:send:${eventId}:${templateId}` }],
                [{ text: '❌ Bekor qilish', callback_data: 'cert:cancel' }]
            ] });
        return;
    }

    if (data.startsWith('cert:send:')) {
        const [, , eventId, templateId] = data.split(':');
        const event = await getEventById(eventId);
        const template = await getCertificateTemplateById(templateId);
        if (!event || !template) { await editTelegramMessage(chatId, messageId, "❌ Topilmadi."); return; }

        let registrationQuestions = [];
        try { registrationQuestions = event.registration_questions ? JSON.parse(event.registration_questions) : []; } catch (e) {}
        // Only people who have no certificate yet: running this twice never sends duplicates, and it can be
        // run again later for people who were scanned in after the first batch.
        const { checkedIn, pending } = await getCertificateRecipients(eventId);
        const skipped = checkedIn.length - pending.length;

        await editTelegramMessage(chatId, messageId, `⏳ ${pending.length} ta sertifikat tayyorlanmoqda...`);

        let viaTelegram = 0, viaEmail = 0, viaPush = 0, failed = 0;
        for (const attendee of pending) {
            try {
                const recipientName = pickCertificateRecipientName(attendee, registrationQuestions);
                const code = await uniqueCertificateCode();
                const verifyUrl = `${SITE_URL}/sertifikat/${code}`;
                const file = await generateCertificateFile(template.image_url, recipientName, template.name_x_pct, template.name_y_pct, code,
                    { sizePct: template.name_size_pct, color: template.name_color, font: template.font });
                const uploadResult = await uploadImage(file.buffer);
                if (!uploadResult.ok) throw new Error(uploadResult.error);

                // Respect what the attendee chose on the event page, but never lose a certificate: if their chosen
                // channel fails (e.g. they blocked the bot) try the other one, and finally a push notice that points
                // to /certificates, where the image can always be downloaded.
                const order = attendee.certificate_delivery === 'email' ? ['email', 'telegram'] : ['telegram', 'email'];
                const ext = file.mime === 'image/jpeg' ? 'jpg' : 'png';
                let deliveredVia = null;
                for (const channel of order) {
                    if (channel === 'email' && attendee.email) {
                        const sent = await sendEmail(attendee.email, `Sertifikatingiz — ${event.title}`,
                            certificateEmailHtml({ recipientName, eventTitle: event.title, verifyUrl, imageUrl: uploadResult.url }),
                            [{ filename: `sertifikat-${code}.${ext}`, content: file.buffer.toString('base64'), content_type: file.mime }]);
                        if (sent && sent.ok) { deliveredVia = 'email'; viaEmail++; break; }
                    } else if (channel === 'telegram' && attendee.telegram_chat_id) {
                        try {
                            await sendCertificateToTelegram(attendee.telegram_chat_id, file, code,
                                `🎓 Tabriklaymiz, ${escapeHtmlForTelegram(recipientName)}!\n\n"${escapeHtmlForTelegram(event.title)}" tadbirida ishtirok etganingiz uchun sertifikatingiz tayyor.\n\n🔎 Haqiqiyligini tekshirish: ${verifyUrl}`);
                            deliveredVia = 'telegram'; viaTelegram++; break;
                        } catch (e) { console.error('Certificate Telegram delivery failed for', attendee.id, e.message); }
                    }
                }
                if (!deliveredVia) {
                    notifyUser(attendee.id, {
                        type: 'certificate',
                        content: `🎓 "${event.title}" tadbiri uchun sertifikatingiz tayyor!`,
                        link: '/certificates',
                        pushTitle: 'Sertifikat tayyor!'
                    });
                    deliveredVia = 'push';
                    viaPush++;
                }

                await recordCertificate({
                    eventId: event.id, userId: attendee.id, templateId: template.id,
                    recipientName, imageUrl: uploadResult.url, deliveredVia, code
                });
            } catch (e) {
                console.error('Certificate generation/send failed for attendee', attendee.id, e);
                failed++;
            }
        }

        await sendTelegramMessageTo(chatId,
            `✅ Tayyor!\n\n📤 Telegram orqali: ${viaTelegram}\n📧 Email orqali: ${viaEmail}\n🔔 Push orqali: ${viaPush}` +
            (skipped ? `\n⏭ Avval olgan (o'tkazib yuborildi): ${skipped}` : '') +
            (failed ? `\n❌ Xatolik: ${failed}` : ''));
    }
}

async function sendTelegramMessageTo(chatId, text, replyMarkup) {
    if (!TELEGRAM_BOT_TOKEN) {
        console.error('TELEGRAM_BOT_TOKEN is not set — cannot send Telegram notification');
        return { ok: false };
    }
    const body = { chat_id: chatId, text, parse_mode: 'HTML' };
    if (replyMarkup) body.reply_markup = replyMarkup;

    const res = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
    });
    return res.json();
}

// Used by the inline-keyboard menu/FAQ so tapping a button updates the same
// message in place, instead of sending a new one every time (feels like a
// real app menu rather than a growing wall of bot replies).
async function editTelegramMessage(chatId, messageId, text, replyMarkup) {
    if (!TELEGRAM_BOT_TOKEN) return { ok: false };
    const body = { chat_id: chatId, message_id: messageId, text, parse_mode: 'HTML' };
    if (replyMarkup) body.reply_markup = replyMarkup;
    const res = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/editMessageText`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
    });
    return res.json();
}

// Every inline-keyboard tap must be acknowledged or the button shows an
// endless loading spinner on the user's end even though we already acted on it.
async function answerCallbackQuery(callbackQueryId, text) {
    if (!TELEGRAM_BOT_TOKEN) return { ok: false };
    const body = { callback_query_id: callbackQueryId };
    if (text) body.text = text;
    const res = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/answerCallbackQuery`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
    });
    return res.json();
}

async function sendTelegramPhotoTo(chatId, buffer, filename, caption, replyMarkup) {
    if (!TELEGRAM_BOT_TOKEN) {
        console.error('TELEGRAM_BOT_TOKEN is not set — cannot send Telegram notification');
        return { ok: false };
    }
    const form = new FormData();
    form.append('chat_id', chatId);
    form.append('caption', caption);
    form.append('parse_mode', 'HTML');
    form.append('photo', new Blob([buffer]), filename || 'screenshot.jpg');
    if (replyMarkup) form.append('reply_markup', JSON.stringify(replyMarkup));

    const res = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendPhoto`, {
        method: 'POST',
        body: form
    });
    return res.json();
}

// Swaps the picture (and caption/buttons) of a photo message already in the chat, so the template editor
// updates one message in place instead of flooding the chat with previews.
async function editTelegramPhoto(chatId, messageId, buffer, caption, replyMarkup) {
    if (!TELEGRAM_BOT_TOKEN) return { ok: false };
    const form = new FormData();
    form.append('chat_id', String(chatId));
    form.append('message_id', String(messageId));
    form.append('media', JSON.stringify({ type: 'photo', media: 'attach://preview', caption, parse_mode: 'HTML' }));
    form.append('preview', new Blob([buffer], { type: 'image/jpeg' }), 'preview.jpg');
    if (replyMarkup) form.append('reply_markup', JSON.stringify(replyMarkup));
    const res = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/editMessageMedia`, { method: 'POST', body: form });
    return res.json();
}

// As a file (not a compressed photo), so a certificate keeps its full quality when re-sent.
async function sendTelegramDocumentTo(chatId, buffer, filename, caption) {
    if (!TELEGRAM_BOT_TOKEN) return { ok: false };
    const form = new FormData();
    form.append('chat_id', String(chatId));
    if (caption) { form.append('caption', caption); form.append('parse_mode', 'HTML'); }
    form.append('document', new Blob([buffer]), filename);
    const res = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendDocument`, { method: 'POST', body: form });
    return res.json();
}

// Existing callers throughout the file use these two to alert the admin team.
// They now reach EVERY admin account and still return the primary admin's
// result, so existing callers keep working unchanged. sendToAllAdmins itself
// returns every copy too ({ primary, copies }), so support requests can store
// the other admins' message ids and route their replies back to the right user.
async function sendToAllAdmins(sendOne) {
    const results = await Promise.all(TELEGRAM_ADMIN_CHAT_IDS.map(async chatId => {
        try { return { chatId, result: await sendOne(chatId) }; }
        catch (err) {
            console.error('Telegram admin send failed for', chatId, err);
            return { chatId, result: null };
        }
    }));
    const primary = results.find(r => r.chatId === TELEGRAM_ADMIN_CHAT_ID);
    return { primary: primary ? primary.result : null, copies: results };
}

async function sendTelegramMessage(text, replyMarkup) {
    return (await sendToAllAdmins(chatId => sendTelegramMessageTo(chatId, text, replyMarkup))).primary;
}

// Removes the buttons from a message once they have been used.
async function clearInlineKeyboard(chatId, messageId) {
    if (!TELEGRAM_BOT_TOKEN) return;
    try {
        await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/editMessageReplyMarkup`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ chat_id: chatId, message_id: messageId, reply_markup: { inline_keyboard: [] } })
        });
    } catch (err) { /* cosmetic only */ }
}

async function sendTelegramPhoto(buffer, filename, caption) {
    return (await sendToAllAdmins(chatId => sendTelegramPhotoTo(chatId, buffer, filename, caption))).primary;
}

const UZ_MONTHS_SERVER = ['yanvar', 'fevral', 'mart', 'aprel', 'may', 'iyun', 'iyul', 'avgust', 'sentabr', 'oktabr', 'noyabr', 'dekabr'];
// Uzbekistan is a fixed UTC+5 year-round (no DST), but the server itself runs
// in UTC (Render's default) — so naively calling .getHours()/.getDate() on a
// Date object returns UTC time, not Tashkent time. That's exactly why
// Telegram reminders were showing a time 5 hours earlier than the site (which
// is fine, because it formats dates in the *browser's* local timezone).
// Explicitly formatting in Asia/Tashkent here fixes that regardless of what
// timezone the server process itself happens to be running in.
function formatUzDateServer(ts) {
    const parts = new Intl.DateTimeFormat('en-US', {
        timeZone: 'Asia/Tashkent',
        day: 'numeric', month: 'numeric', year: 'numeric',
        hour: '2-digit', minute: '2-digit', hour12: false
    }).formatToParts(new Date(ts));
    const get = (type) => parts.find(p => p.type === type).value;
    const day = get('day');
    const month = UZ_MONTHS_SERVER[parseInt(get('month'), 10) - 1];
    const year = get('year');
    // hour12:false with Intl can format midnight as "24" instead of "00" —
    // normalize that edge case.
    const hour = get('hour') === '24' ? '00' : get('hour');
    const minute = get('minute');
    return `${day} ${month} ${year}, ${hour}:${minute}`;
}

function escapeHtmlForTelegram(str) {
    return String(str || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
}

// ---------- Telegram webhook: /block and /unblock admin commands ----------
// Security has three layers:
//  1. The URL path includes the bot token itself — only Telegram and you know this.
//  2. Telegram's X-Telegram-Bot-Api-Secret-Token header is checked against our own secret.
//  3. Even if both of those were somehow bypassed, commands are only honored if they
//     come from your specific Telegram chat ID — nobody else's /block command does anything.
const TELEGRAM_WEBHOOK_SECRET = secretFromEnv('TELEGRAM_WEBHOOK_SECRET');

// Tells Telegram where to send bot messages. Runs on every server start, so
// after changing TELEGRAM_BOT_TOKEN (new bot) a restart is all that is needed.
async function registerTelegramWebhook() {
    if (!TELEGRAM_BOT_TOKEN) {
        console.warn('Telegram: TELEGRAM_BOT_TOKEN is not set, bot is disabled');
        return;
    }
    try {
        const res = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/setWebhook`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                url: `${SITE_URL}/telegram/webhook/${TELEGRAM_BOT_TOKEN}`,
                secret_token: TELEGRAM_WEBHOOK_SECRET,
                allowed_updates: ['message', 'callback_query']
            })
        });
        const data = await res.json();
        console.log(data.ok ? 'Telegram webhook registered' : 'Telegram webhook NOT registered: ' + data.description);
    } catch (err) {
        console.error('Telegram webhook registration failed:', err);
    }
}

app.post(`/telegram/webhook/${TELEGRAM_BOT_TOKEN}`, async (req, res) => {
    // Always respond 200 quickly so Telegram doesn't retry — even on auth failures,
    // since we don't want to leak info via different response codes.
    res.sendStatus(200);

    const headerToken = req.get('X-Telegram-Bot-Api-Secret-Token');
    if (!safeEqual(headerToken, TELEGRAM_WEBHOOK_SECRET)) {
        console.warn('Telegram webhook: secret token mismatch, ignoring request');
        return;
    }

    // ---------- Inline menu / FAQ button taps ----------
    const callbackQuery = req.body && req.body.callback_query;
    if (callbackQuery) {
        try {
            const cbChatId = String(callbackQuery.message.chat.id);
            const cbMessageId = callbackQuery.message.message_id;
            const data = callbackQuery.data || '';
            let cbToast;   // small pop-up shown to whoever tapped the button

            if (data === 'menu:main') {
                await editTelegramMessage(cbChatId, cbMessageId, botMainMenuText(), botMainMenuKeyboard());
            } else if (data === 'menu:faq') {
                await editTelegramMessage(cbChatId, cbMessageId,
                    "❓ <b>Tez-tez so'raladigan savollar</b>\n\nQaysi savol sizni qiziqtiradi?",
                    botFaqListKeyboard());
            } else if (data === 'menu:link') {
                await editTelegramMessage(cbChatId, cbMessageId,
                    `🔗 <b>Hisobni ulash</b>\n\nSaytdagi <b>Profil</b> sahifasiga o'ting va "Telegram ulash" tugmasini bosing — sizni shu botga qaytarib yuboradi va avtomatik ulanadi.\n\nTelegram akkauntingizni almashtirgan bo'lsangiz, profilda "Almashtirish" tugmasini bosing. Eski akkauntdan uzish uchun unda /unlink yuboring.\n\n${SITE_URL}/profile`,
                    { inline_keyboard: [[{ text: '⬅️ Bosh menyu', callback_data: 'menu:main' }]] });
            } else if (data === 'menu:help') {
                await editTelegramMessage(cbChatId, cbMessageId,
                    "🆘 <b>Yordam so'rash</b>\n\nShu botga xohlagan xabaringizni yozing — jamoamizga to'g'ridan-to'g'ri yetadi. Qayta buyruq yozish shart emas, faqat yozavering.",
                    { inline_keyboard: [[{ text: '⬅️ Bosh menyu', callback_data: 'menu:main' }]] });
            } else if (data.startsWith('faq:')) {
                const faqItem = BOT_FAQ.find(f => f.id === data.slice(4));
                if (faqItem) {
                    await editTelegramMessage(cbChatId, cbMessageId, `<b>${faqItem.q}</b>\n\n${faqItem.a}`, botFaqAnswerKeyboard());
                }
            } else if (data === 'menu:certs') {
                await sendUserCertificates(cbChatId);
            } else if (data.startsWith('ucert:')) {
                await handleUserCertCallback(cbChatId, data);
            } else if (data.startsWith('cert:') && isTelegramAdmin(cbChatId)) {
                await handleCertCallback(cbChatId, cbMessageId, data);
            } else if (data.startsWith('adc:')) {
                cbToast = await handleAccountDeletionCancelCallback(callbackQuery, cbChatId, cbMessageId, data);
            } else if (data.startsWith('tl:')) {
                cbToast = await handleTelegramLoginCallback(callbackQuery, cbChatId, cbMessageId, data);
            } else if (data.startsWith('evt:')) {
                // Event approve / reject buttons. Only an admin's own Telegram account counts
                // (checked on the tapper, not on the chat, so group chats can't be abused).
                const tapperId = String((callbackQuery.from && callbackQuery.from.id) || '');
                const [, decision, idStr] = data.split(':');
                const eventId = Number(idStr);
                if (!isTelegramAdmin(tapperId)) {
                    cbToast = 'Ruxsat yo‘q';
                } else if (!['approve', 'reject'].includes(decision) || !Number.isInteger(eventId)) {
                    cbToast = 'Noto‘g‘ri buyruq';
                } else {
                    const event = await getEventById(eventId);
                    if (!event) {
                        cbToast = 'Tadbir topilmadi';
                    } else if (event.status !== 'pending') {
                        cbToast = `Allaqachon ko'rib chiqilgan (${event.status})`;
                        await clearInlineKeyboard(cbChatId, cbMessageId);
                    } else {
                        const r = await applyEventDecision(eventId, decision);
                        cbToast = decision === 'approve' ? '✅ Tasdiqlandi' : '❌ Rad etildi';
                        await clearInlineKeyboard(cbChatId, cbMessageId);
                        await sendTelegramMessageTo(cbChatId, decision === 'approve'
                            ? `✅ Tadbir tasdiqlandi: <b>${escapeHtmlForTelegram(event.title)}</b>\nSana: ${r.dateStr}\n` +
                              (r.isPast ? `⚠️ Bu sana allaqachon o'tgan — tadbir "Tashkil qilingan tadbirlar" bo'limida ko'rinadi.` : `Tadbir "Kelayotgan tadbirlar" bo'limida darhol ko'rinadi.`)
                            : `❌ Tadbir rad etildi: <b>${escapeHtmlForTelegram(event.title)}</b>`);
                    }
                }
            }

            await answerCallbackQuery(callbackQuery.id, cbToast);
        } catch (err) {
            console.error('Telegram callback_query error:', err);
        }
        return;
    }

    const message = req.body && req.body.message;
    if (!message || !message.chat) return;

    const fromChatId = String(message.chat.id);
    const isAdmin = isTelegramAdmin(fromChatId);

    try {
        // ---------- Account linking: /start <token> from ANY sender ----------
        // Comes from the deep link generated in the profile page. Handled before
        // admin-command routing and before the generic "treat as support message"
        // fallback, so it never accidentally gets forwarded to the admin instead.
        const startMatch = (message.text || '').trim().match(/^\/start\s+(\S+)/);
        if (startMatch) {
            if (startMatch[1].startsWith('login_')) {
                await handleTelegramLoginStart(fromChatId, startMatch[1].slice(6));
                return;
            }
            const link = await linkTelegramByToken(startMatch[1], fromChatId);
            if (link.ok) {
                await sendTelegramMessageTo(fromChatId,
                    `✅ Telegram hisobingiz @${escapeHtmlForTelegram(link.user.username)} bilan ulandi! Endi like, xabar va tadbir bildirishnomalarini shu yerda olasiz.` +
                    (link.replacedPrevious ? `\n\n🔁 Eski Telegram akkauntingiz uzildi.` : '') +
                    `\n\nUzish kerak bo'lsa: /unlink`);
            } else if (link.reason === 'chat_in_use') {
                await sendTelegramMessageTo(fromChatId,
                    `⚠️ Bu Telegram allaqachon <b>@${escapeHtmlForTelegram(link.otherUsername)}</b> hisobiga ulangan.\n\nUni uzish uchun shu yerda /unlink yuboring, so'ng profilingizdagi tugmani qaytadan bosing.`);
            } else if (link.reason === 'expired') {
                await sendTelegramMessageTo(fromChatId, "❌ Havola muddati tugagan (15 daqiqa). Profilingizdan yangi havola oling.");
            } else {
                await sendTelegramMessageTo(fromChatId, "❌ Havola noto'g'ri yoki allaqachon ishlatilgan. Profilingizdan qaytadan urinib ko'ring.");
            }
            return;
        }

        // ---------- /unlink: disconnect this Telegram chat from its BirMillat profile ----------
        if (/^\/unlink(@\w+)?$/i.test((message.text || '').trim())) {
            const linked = await db.execute({ sql: 'SELECT username FROM users WHERE telegram_chat_id = ?', args: [fromChatId] });
            if (!linked.rows.length) {
                await sendTelegramMessageTo(fromChatId, "Bu Telegram hech qaysi BirMillat hisobiga ulanmagan.");
                return;
            }
            await db.execute({
                sql: 'UPDATE users SET telegram_chat_id = NULL, telegram_link_token = NULL, telegram_link_token_expires = NULL WHERE telegram_chat_id = ?',
                args: [fromChatId]
            });
            const names = linked.rows.map(r => '@' + escapeHtmlForTelegram(r.username)).join(', ');
            await sendTelegramMessageTo(fromChatId,
                `🔌 Telegram ${names} hisobidan uzildi.\n\nYangi akkauntni ulash uchun: ${SITE_URL}/profile → Telegram → "Ulash".`);
            return;
        }

        // ---------- Phone signup, step 2: the person shares THEIR OWN contact ----------
        // Typing a code only proves they can see the website. Sharing the contact through Telegram's
        // button proves the Telegram account really owns that phone number (Telegram fills in
        // contact.user_id itself, so it can't be faked by typing a number).
        if (message.contact) {
            if (await handleTelegramLoginContact(fromChatId, message)) return;
            const removeKb = { remove_keyboard: true };
            const contact = message.contact;
            if (!contact.user_id || !message.from || String(contact.user_id) !== String(message.from.id)) {
                await sendTelegramMessageTo(fromChatId, "❌ Iltimos, pastdagi tugma orqali <b>o'zingizning</b> raqamingizni ulashing (boshqa odamning kontaktini emas).");
                return;
            }
            const claimed = await db.execute({
                sql: `SELECT * FROM verification_codes WHERE claimed_chat_id = ? AND purpose = 'register' AND used = 0
                      ORDER BY created_at DESC, id DESC LIMIT 1`,
                args: [fromChatId]
            });
            const codeRow = claimed.rows[0];
            if (!codeRow || codeRow.expires_at < Date.now()) {
                await sendTelegramMessageTo(fromChatId, "Avval saytda ko'rsatilgan 6 xonali kodni shu yerga yuboring, so'ng raqamingizni ulashing.", removeKb);
                return;
            }
            const identifier = codeRow.email; // the phone number typed on the website
            const typedDigits = String(identifier).replace(/\D/g, '');
            const sharedDigits = String(contact.phone_number || '').replace(/\D/g, '');
            // Telegram gives the full international number; the person may have typed it without the country code.
            const sameNumber = typedDigits.length >= 9 && (sharedDigits === typedDigits || sharedDigits.endsWith(typedDigits));
            if (!sameNumber) {
                await sendTelegramMessageTo(fromChatId, "❌ Ulashilgan raqam saytda kiritilgan raqamga mos kelmadi. Saytga qaytib, o'z raqamingiz bilan qaytadan ro'yxatdan o'ting.", removeKb);
                return;
            }
            const pending = await getPendingRegistration(identifier);
            if (!pending || pending.method !== 'phone') {
                await sendTelegramMessageTo(fromChatId, "❌ Ro'yxatdan o'tish so'rovi topilmadi yoki muddati tugagan. Saytdan qaytadan boshlang.", removeKb);
                return;
            }
            const result = await verifyCode(identifier, codeRow.code, 'register');
            if (!result.valid) {
                await sendTelegramMessageTo(fromChatId, "❌ " + result.reason, removeKb);
                return;
            }

            const existingUsername = await getUser(pending.username);
            const existingPhone = await getUserByPhone(identifier);
            if (existingUsername || existingPhone) {
                await deletePendingRegistration(identifier);
                await sendTelegramMessageTo(fromChatId, "❌ Bu foydalanuvchi nomi yoki raqam allaqachon band. Saytda qaytadan ro'yxatdan o'ting.", removeKb);
                return;
            }

            const userId = await createUserSafely(pending.username, null, identifier, pending.password_hash);
            await deletePendingRegistration(identifier);
            // Link this chat for notifications and password reset, unless it already belongs to another profile.
            const chatTaken = await db.execute({ sql: 'SELECT username FROM users WHERE telegram_chat_id = ? LIMIT 1', args: [fromChatId] });
            let linkNote = '';
            if (chatTaken.rows[0]) {
                linkNote = `\n\n⚠️ Bu Telegram allaqachon @${escapeHtmlForTelegram(chatTaken.rows[0].username)} hisobiga ulangan, shuning uchun yangi hisobga ulanmadi. Keyinroq profilingizdan ulashingiz mumkin.`;
            } else {
                await db.execute({ sql: 'UPDATE users SET telegram_chat_id = ? WHERE id = ?', args: [fromChatId, userId] });
            }

            await sendTelegramMessageTo(fromChatId,
                `✅ Tasdiqlandi! @${escapeHtmlForTelegram(pending.username)} hisobingiz yaratildi. Endi saytga kirishingiz mumkin.${linkNote}`, removeKb);
            return;
        }

        // ---------- Phone signup, step 1: bare 6-digit code from ANY sender ----------
        // The person registered with a phone number and saw this code on-screen. Sending it here ties
        // this chat to that signup; the account is only created after step 2 (sharing the contact).
        const codeMatch = (message.text || '').trim().match(/^\/?verify\s+(\d{6})$/i) || (message.text || '').trim().match(/^(\d{6})$/);
        if (codeMatch) {
            // Guessing codes through the bot is limited too.
            if (rl.hit('tg-code-chat', fromChatId, 10, 10 * 60 * 1000)) {
                await sendTelegramMessageTo(fromChatId, "⏳ Juda ko'p urinish. Birozdan so'ng qayta urinib ko'ring.");
                return;
            }
            const code = codeMatch[1];
            const codeRow = await findActiveCodeByCodeOnly(code, 'register');
            if (!codeRow) {
                await sendTelegramMessageTo(fromChatId, "❌ Kod noto'g'ri yoki muddati tugagan. Saytga qaytib, yangi kod oling.");
                return;
            }
            const identifier = codeRow.email; // holds the phone number for phone signups
            const pending = await getPendingRegistration(identifier);
            if (!pending || pending.method !== 'phone') {
                await sendTelegramMessageTo(fromChatId, "❌ Bu kod telefon orqali ro'yxatdan o'tish uchun emas.");
                return;
            }
            await db.execute({ sql: 'UPDATE verification_codes SET claimed_chat_id = ? WHERE id = ?', args: [fromChatId, codeRow.id] });
            await sendTelegramMessageTo(fromChatId,
                "✅ Kod qabul qilindi.\n\n📱 Oxirgi qadam: pastdagi tugma orqali telefon raqamingizni ulashing. Bu raqam saytda kiritgan raqamingiz bilan bir xil bo'lishi kerak.",
                { keyboard: [[{ text: '📱 Raqamni ulashish', request_contact: true }]], resize_keyboard: true, one_time_keyboard: true });
            return;
        }

        // ---------- /sertifikatlarim: anyone can fetch their own certificates again, as often as they like ----------
        if (/^\/(sertifikatlarim|sertifikatim|mycertificates)(@\w+)?$/i.test((message.text || '').trim())) {
            await sendUserCertificates(fromChatId);
            return;
        }

        // ---------- Bare /start, /help or /menu from a non-admin (tapped the
        // bot's own "Start" button, no linking token) — show the interactive
        // menu without notifying the admin. Only /muammo further down
        // triggers that.
        if (!isAdmin) {
            const bareCommand = (message.text || '').trim().toLowerCase();
            if (bareCommand === '/start' || bareCommand === '/help' || bareCommand === '/menu') {
                await sendTelegramMessageTo(fromChatId, botMainMenuText(), botMainMenuKeyboard());
                return;
            }
        }

        // ---------- Admin chat: commands, or a reply/plain message to forward back to a user ----------
        if (isAdmin) {
            const draftConsumed = await handleAdminPostDraftMessage(fromChatId, message);
            if (draftConsumed) return;
            const certDraftConsumed = await handleAdminCertDraftMessage(fromChatId, message);
            if (certDraftConsumed) return;
            const bmConsumed = await handleBirmillaterAdminMessage(fromChatId, message);
            if (bmConsumed) return;

            if (message.reply_to_message) {
                // You replied (Telegram's native Reply) to a message we forwarded —
                // route your reply back to whichever user that thread belongs to.
                // This is still the only way to target a thread that isn't the
                // most recent one.
                const repliedToId = String(message.reply_to_message.message_id);
                const thread = await findSupportThreadForAdminReply(fromChatId, repliedToId);
                if (!thread) {
                    await sendTelegramMessageTo(fromChatId, "⚠️ Bu xabarning kimga tegishli ekanini topa olmadim.");
                    return;
                }

                const replyText = message.text || message.caption || '';
                if (thread.telegram_chat_id && thread.telegram_chat_id !== 'website') {
                    await sendTelegramMessageTo(thread.telegram_chat_id, replyText);
                }
                await recordSupportMessage({
                    telegramChatId: thread.telegram_chat_id,
                    websiteUsername: thread.website_username,
                    direction: 'out',
                    content: replyText
                });
                await sendTelegramMessageTo(fromChatId, "✅ Javobingiz yuborildi.");
                return;
            }

            const text = (message.text || '').trim();
            const blockMatch = text.match(/^\/block\s+@?(\S+)/i);
            const unblockMatch = text.match(/^\/unblock\s+@?(\S+)/i);
            const deleteArticleMatch = text.match(/^\/delete_article\s+(\d+)/i);
            const isKnownCommand = blockMatch || unblockMatch || deleteArticleMatch ||
                text === '/post' || text === '/post_off' || text === '/start' || text === '/help' || text === '/menu' ||
                text === '/sertifikat_shablon' || text === '/sertifikat_sozla' || text === '/sertifikat';

            if (blockMatch) {
                const username = blockMatch[1];
                const success = await setUserBlocked(username, true);
                await sendTelegramMessageTo(fromChatId, success
                    ? `🚫 @${escapeHtmlForTelegram(username)} bloklandi.`
                    : `❌ @${escapeHtmlForTelegram(username)} topilmadi.`);
            } else if (unblockMatch) {
                const username = unblockMatch[1];
                const success = await setUserBlocked(username, false);
                await sendTelegramMessageTo(fromChatId, success
                    ? `✅ @${escapeHtmlForTelegram(username)} blokdan chiqarildi.`
                    : `❌ @${escapeHtmlForTelegram(username)} topilmadi.`);
            } else if (deleteArticleMatch) {
                const articleId = deleteArticleMatch[1];
                const result = await deleteArticleAndWarnAuthor(articleId);
                if (!result.ok) {
                    await sendTelegramMessageTo(fromChatId, `❌ Maqola (ID: ${escapeHtmlForTelegram(articleId)}) topilmadi — ehtimol allaqachon o'chirilgan.`);
                } else {
                    let msg = `🗑 Maqola o'chirildi: "${escapeHtmlForTelegram(result.article.title)}"\n` +
                        `⚠️ @${escapeHtmlForTelegram(result.article.author_username)} ga ogohlantirish berildi (${result.newWarningCount}/3).`;
                    if (result.banned) {
                        msg += `\n\n🚫 3-ogohlantirishga yetdi — @${escapeHtmlForTelegram(result.article.author_username)} avtomatik bloklandi.`;
                    }
                    await sendTelegramMessageTo(fromChatId, msg);
                }
            } else if (text === '/post') {
                adminPostDrafts.set(fromChatId, { step: 'choose_template' });
                await sendTelegramMessageTo(fromChatId, "Qanday post yaratmoqchisiz?", {
                    keyboard: [['📝 Faqat matn'], ['🖼 Rasm bilan']],
                    resize_keyboard: true,
                    one_time_keyboard: true
                });
            } else if (text === '/post_off') {
                await deactivateAllHomePosts();
                await sendTelegramMessageTo(fromChatId, "✅ Joriy e'lon bosh sahifadan olib tashlandi.");
            } else if (text === '/sertifikat_shablon') {
                adminCertDrafts.set(fromChatId, { step: 'awaiting_name' });
                await sendTelegramMessageTo(fromChatId, "Yangi sertifikat shabloni. Avval nomini yuboring (masalan: \"Ishtirokchi sertifikati\"):");
            } else if (text === '/sertifikat_sozla') {
                const templates = await getCertificateTemplates();
                if (templates.length === 0) {
                    await sendTelegramMessageTo(fromChatId, "Hali birorta shablon yo'q. Avval /sertifikat_shablon orqali yarating.");
                } else {
                    await sendTelegramMessageTo(fromChatId, "Qaysi shablonda ism joyini/hajmini/rangini sozlaymiz?", {
                        inline_keyboard: templates.slice(0, 10).map(t => ([{ text: t.name.slice(0, 60), callback_data: `cert:edit:${t.id}` }]))
                    });
                }
            } else if (text === '/sertifikat') {
                const templates = await getCertificateTemplates();
                if (templates.length === 0) {
                    await sendTelegramMessageTo(fromChatId, "Hali birorta shablon yo'q. Avval /sertifikat_shablon orqali shablon yarating.");
                } else {
                    const pastEvents = await getStartedEvents(10);
                    if (pastEvents.length === 0) {
                        await sendTelegramMessageTo(fromChatId, "Hali o'tgan tadbirlar yo'q.");
                    } else {
                        // The number after ✅ is how many people are checked in at that event right now, so it is
                        // obvious which one to pick (and which one has nobody scanned yet).
                        const counts = await db.execute(`SELECT event_id, COUNT(*) AS n FROM event_checkins WHERE status = 'checked_in' GROUP BY event_id`);
                        const checkedByEvent = new Map(counts.rows.map(r => [Number(r.event_id), Number(r.n)]));
                        await sendTelegramMessageTo(fromChatId, "Qaysi tadbir uchun sertifikat yubormoqchisiz?\n(✅ — hozir check-in qilgan odamlar soni)", {
                            inline_keyboard: pastEvents.map(ev => ([{ text: `${ev.title.slice(0, 44)} · ✅ ${checkedByEvent.get(Number(ev.id)) || 0}`, callback_data: `cert:ev:${ev.id}` }]))
                        });
                    }
                }
            } else if (text === '/start' || text === '/help' || text === '/menu') {
                await sendTelegramMessageTo(fromChatId, 
                    `<b>BirMillat admin buyruqlari</b>\n\n` +
                    `/block foydalanuvchi_nomi — hisobni bloklash\n` +
                    `/unblock foydalanuvchi_nomi — blokdan chiqarish\n` +
                    `/delete_article ID — maqolani o'chirish va muallifga ogohlantirish berish (3-ogohlantirish = avtomatik blok)\n` +
                    `/post — bosh sahifada ko'rinadigan yangi e'lon yaratish\n` +
                    `/post_off — joriy e'lonni bosh sahifadan olib tashlash\n` +
                    `/sertifikat_shablon — yangi sertifikat shabloni yaratish (fon rasm, ism joyi/hajmi/rangi tugmalar bilan)\n` +
                    `/sertifikat_sozla — mavjud shablonda ism joyi, hajmi va rangini qayta sozlash\n` +
                    `/sertifikat — tadbir ishtirokchilariga sertifikat yuborish\n` +
                    `/addbirmillater — yangi BirMillater qo'shish (savol-javob orqali)\n` +
                    `/birmillaters — BirMillaters (volontyorlar) sahifasini boshqarish\n\n` +
                    `Foydalanuvchiga javob berish uchun, uning xabariga Telegram'ning "Reply" funksiyasidan foydalaning, ` +
                    `yoki shunchaki yozing — xabaringiz sizga oxirgi murojaat qilgan foydalanuvchiga yuboriladi.\n\n` +
                    `(Foydalanuvchilar uchun tugmali menyu /menu buyrug'i orqali ochiladi.)`
                );
            } else if (!isKnownCommand && (message.text || message.photo)) {
                // Not a recognized command and not a native Reply — treat it as
                // a reply to whoever messaged support most recently, so you
                // never have to prefix a command just to answer someone.
                const thread = await getMostRecentSupportThread();
                if (!thread) {
                    await sendTelegramMessageTo(fromChatId, "ℹ️ Hozircha hech kim yordam so'ramagan — javob berishga hech narsa yo'q.");
                    return;
                }
                const replyText = message.text || message.caption || '';
                if (thread.telegram_chat_id && thread.telegram_chat_id !== 'website') {
                    await sendTelegramMessageTo(thread.telegram_chat_id, replyText);
                }
                await recordSupportMessage({
                    telegramChatId: thread.telegram_chat_id,
                    websiteUsername: thread.website_username,
                    direction: 'out',
                    content: replyText
                });
                const whoLabel = thread.website_username ? `@${escapeHtmlForTelegram(thread.website_username)}` : "oxirgi murojaatchi";
                await sendTelegramMessageTo(fromChatId, `✅ ${whoLabel}ga yuborildi. (Aniq odamga yuborish uchun uning xabariga Reply qiling)`);
            }
            return;
        }

        // ---------- Anyone else: treat as an incoming support message ----------
        // /muammo is the documented entry point (shown in the bot's description /
        // support.html), but it isn't required — any message from a non-admin
        // chat is forwarded as-is, so once someone has written /muammo once,
        // every message after that keeps going through with no prefix needed.
        if ((message.text || '').trim().toLowerCase() === '/muammo') {
            await sendTelegramMessageTo(fromChatId,
                "👋 Yordam bo'limiga xush kelibsiz!\n\nMuammoingizni yoki savolingizni shu yerga yozing — jamoamiz tez orada javob beradi. Rasm ham yuborishingiz mumkin. Boshqa buyruq kiritish shart emas, shunchaki yozavering.");
            return;
        }

        const fromName = [message.from?.first_name, message.from?.last_name].filter(Boolean).join(' ') ||
            message.from?.username || 'Noma\'lum';
        const telegramUsername = message.from?.username ? `@${message.from.username}` : null;

        // If this Telegram chat is linked to a BirMillat account, surface that
        // directly — a clickable link straight to their profile, not just a
        // Telegram display name that tells you nothing about who they are on
        // the actual platform.
        const linkedUser = await getUserByTelegramChatId(fromChatId);
        const identityLine = linkedUser
            ? `Kimdan: ${escapeHtmlForTelegram(fromName)}${telegramUsername ? ' (' + escapeHtmlForTelegram(telegramUsername) + ')' : ''}\n` +
              `Hisob: <a href="${SITE_URL}/u/${encodeURIComponent(linkedUser.username)}">@${escapeHtmlForTelegram(linkedUser.username)}</a>`
            : `Kimdan: ${escapeHtmlForTelegram(fromName)}${telegramUsername ? ' (' + escapeHtmlForTelegram(telegramUsername) + ')' : ''}\n` +
              `Hisob: ulanmagan (faqat Telegram orqali yozmoqda)`;

        let forwarded;
        let adminCopies = [];
        const captionHeader = `💬 <b>Yordam so'rovi</b>\n${identityLine}`;

        if (message.photo && message.photo.length > 0) {
            // Telegram sends multiple resolutions; the last one is the largest.
            const fileId = message.photo[message.photo.length - 1].file_id;
            const fileRes = await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/getFile?file_id=${fileId}`);
            const fileData = await fileRes.json();
            if (fileData.ok) {
                const fileUrl = `https://api.telegram.org/file/bot${TELEGRAM_BOT_TOKEN}/${fileData.result.file_path}`;
                const imgRes = await fetch(fileUrl);
                const buffer = Buffer.from(await imgRes.arrayBuffer());
                const caption = `${captionHeader}\n${message.caption ? escapeHtmlForTelegram(message.caption) : ''}`;
                const sent = await sendToAllAdmins(chatId => sendTelegramPhotoTo(chatId, buffer, 'support.jpg', caption));
                forwarded = sent.primary;
                adminCopies = sent.copies;
            }
        } else if (message.text) {
            const text = `${captionHeader}\n\n${escapeHtmlForTelegram(message.text)}`;
            const sent = await sendToAllAdmins(chatId => sendTelegramMessageTo(chatId, text));
            forwarded = sent.primary;
            adminCopies = sent.copies;
        }

        if (forwarded && forwarded.ok && forwarded.result) {
            await recordSupportMessage({
                telegramChatId: fromChatId,
                websiteUsername: linkedUser ? linkedUser.username : null,
                direction: 'in',
                content: message.text || message.caption || '[rasm]',
                adminMessageId: forwarded.result.message_id
            });
            // Copies that went to the other admin accounts, so they can reply too.
            for (const copy of adminCopies) {
                if (copy.chatId !== TELEGRAM_ADMIN_CHAT_ID && copy.result && copy.result.ok && copy.result.result) {
                    try {
                        await saveSupportAdminCopy(copy.chatId, copy.result.result.message_id, fromChatId, linkedUser ? linkedUser.username : null);
                    } catch (err) { console.error('saveSupportAdminCopy failed:', err); }
                }
            }
            await sendTelegramMessageTo(fromChatId, "Xabaringiz qabul qilindi. Tez orada javob beramiz!");
        }
    } catch (err) {
        console.error('Telegram webhook error:', err);
    }
});

// Website support: submit a message (+ optional screenshot), routed through
// the same admin reply mechanism as direct Telegram messages.
app.post('/api/support', limit('support', 8, 10 * 60 * 1000), upload.single('screenshot'), async (req, res) => {
    try {
        const { message, claimedUsername } = req.body;
        const sessionUser = req.session.userId ? await getUserById(req.session.userId) : null;
        const username = sessionUser?.username || null;

        let identity;
        if (username) {
            identity = `<a href="${SITE_URL}/u/${encodeURIComponent(username)}">@${escapeHtmlForTelegram(username)}</a> (vebsayt, tizimga kirgan)`;
        } else if (claimedUsername && claimedUsername.trim()) {
            // Not logged in (e.g. a blocked account) — they typed their username manually.
            // Label it clearly as unverified since we can't confirm it ourselves.
            identity = `@${escapeHtmlForTelegram(claimedUsername.trim())} (o'zi yozgan, tasdiqlanmagan)`;
        } else {
            identity = "Mehmon (username ko'rsatilmagan)";
        }

        const captionHeader = `💬 <b>Yordam so'rovi</b>\nKimdan: ${identity}`;

        let forwarded;
        if (req.file) {
            const caption = `${captionHeader}\n${message ? escapeHtmlForTelegram(message) : ''}`;
            forwarded = await sendTelegramPhoto(req.file.buffer, req.file.originalname, caption);
        } else {
            if (!message || !message.trim()) {
                return res.status(400).json({ error: 'Xabar bo‘sh bo‘lishi mumkin emas' });
            }
            forwarded = await sendTelegramMessage(`${captionHeader}\n\n${escapeHtmlForTelegram(message)}`);
        }

        if (forwarded && forwarded.ok && forwarded.result) {
            await recordSupportMessage({
                telegramChatId: 'website',
                websiteUsername: username || (claimedUsername ? claimedUsername.trim() : null),
                direction: 'in',
                content: message || '[rasm]',
                adminMessageId: forwarded.result.message_id
            });
        }

        res.json({ success: true });
    } catch (err) {
        console.error('api/support error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// Poll for admin replies to this user's website support thread
app.get('/api/support/replies', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const user = await getUserById(req.session.userId);
        const result = await db.execute({
            sql: `SELECT content, created_at FROM support_messages
                  WHERE website_username = ? AND direction = 'out'
                  ORDER BY created_at ASC`,
            args: [user.username]
        });
        res.json(result.rows);
    } catch (err) {
        console.error('api/support/replies error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// Report a user, with an optional screenshot attached
app.post('/api/report', limit('report', 8, 10 * 60 * 1000), upload.single('screenshot'), async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const reporter = await getUserById(req.session.userId);
        const { reportedUsername, reason, details } = req.body;

        if (!reportedUsername || !reason) {
            return res.status(400).json({ error: "Foydalanuvchi va sabab ko'rsatilishi shart" });
        }

        const caption =
            `🚩 <b>Yangi shikoyat</b>\n\n` +
            `<b>Shikoyat qilingan:</b> @${escapeHtmlForTelegram(reportedUsername)}\n` +
            `<b>Shikoyat qildi:</b> @${escapeHtmlForTelegram(reporter.username)}\n` +
            `<b>Sabab:</b> ${escapeHtmlForTelegram(reason)}\n` +
            (details ? `<b>Tafsilotlar:</b> ${escapeHtmlForTelegram(details)}` : '');

        if (req.file) {
            await sendTelegramPhoto(req.file.buffer, req.file.originalname, caption);
        } else {
            await sendTelegramMessage(caption);
        }

        res.json({ success: true });
    } catch (err) {
        console.error('api/report error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// General contact / business / ad inquiries — no login required
app.post('/api/contact', limit('contact', 5, 10 * 60 * 1000), async (req, res) => {
    try {
        const { name, contact, message } = req.body;
        if (!message || !message.trim()) {
            return res.status(400).json({ error: 'Xabar bo‘sh bo‘lishi mumkin emas' });
        }

        const text =
            `📩 <b>Yangi murojaat</b>\n\n` +
            `<b>Ism:</b> ${escapeHtmlForTelegram(name || 'Ko‘rsatilmagan')}\n` +
            `<b>Aloqa:</b> ${escapeHtmlForTelegram(contact || 'Ko‘rsatilmagan')}\n` +
            `<b>Xabar:</b> ${escapeHtmlForTelegram(message)}`;

        await sendTelegramMessage(text);
        res.json({ success: true });
    } catch (err) {
        console.error('api/contact error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---------- Articles ("Maqolalar") ----------
app.get('/api/articles', async (req, res) => {
    try {
        const rows = await listArticles();
        res.json(rows.map(a => ({
            id: a.id,
            title: a.title,
            excerpt: a.content.length > 220 ? a.content.slice(0, 220).trim() + '…' : a.content,
            createdAt: a.created_at,
            likeCount: a.like_count,
            author: { username: a.author_username, name: a.author_name, photoUrl: a.author_photo }
        })));
    } catch (err) {
        console.error('api/articles error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/articles', limit('article-create', 10, 60 * 60 * 1000, (req) => String(req.session.userId || clientIp(req))), async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const { title, content } = req.body;
        if (typeof title !== 'string' || !title.trim()) {
            return res.status(400).json({ error: 'Sarlavha kerak' });
        }
        if (typeof content !== 'string' || !content.trim()) {
            return res.status(400).json({ error: 'Maqola matni kerak' });
        }
        // Articles are plain text. Sizes are capped so nobody can fill the database with one request.
        if (title.trim().length > 150) {
            return res.status(400).json({ error: "Sarlavha 150 belgidan oshmasligi kerak" });
        }
        if (content.trim().length > 20000) {
            return res.status(400).json({ error: "Maqola 20 000 belgidan oshmasligi kerak" });
        }
        const id = await createArticle(req.session.userId, title.trim(), content.trim());
        const author = await getUserById(req.session.userId);
        broadcastPush({
            title: '📰 Yangi maqola',
            body: `${author.name || author.username}: ${title.trim()}`,
            link: `/articles/${id}`
        }, req.session.userId);
        res.json({ success: true, id });
    } catch (err) {
        console.error('api/articles create error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/articles/:id', async (req, res) => {
    try {
        const article = await getArticleById(req.params.id);
        if (!article) return res.status(404).json({ error: 'Maqola topilmadi' });
        const isLiked = req.session.userId ? await isArticleLiked(article.id, req.session.userId) : false;
        res.json({
            id: article.id,
            title: article.title,
            content: article.content,
            createdAt: article.created_at,
            likeCount: article.like_count,
            isLiked,
            isAuthor: !!req.session.userId && article.author_id === req.session.userId,
            author: { username: article.author_username, name: article.author_name, photoUrl: article.author_photo }
        });
    } catch (err) {
        console.error('api/articles/:id error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.delete('/api/articles/:id', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const article = await getArticleById(req.params.id);
        if (!article) return res.status(404).json({ error: 'Maqola topilmadi' });
        if (article.author_id !== req.session.userId) {
            return res.status(403).json({ error: "Faqat muallif o'z maqolasini o'chirishi mumkin" });
        }
        await deleteArticle(req.params.id);
        res.json({ success: true });
    } catch (err) {
        console.error('api/articles delete error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/articles/:id/like', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const article = await getArticleById(req.params.id);
        if (!article) return res.status(404).json({ error: 'Maqola topilmadi' });

        const alreadyLiked = await isArticleLiked(article.id, req.session.userId);
        if (alreadyLiked) {
            await unlikeArticle(article.id, req.session.userId);
        } else {
            await likeArticle(article.id, req.session.userId);
            if (article.author_id !== req.session.userId) {
                const liker = await getUserById(req.session.userId);
                notifyUser(article.author_id, {
                    type: 'article_like',
                    content: `❤️ @${liker.username} sizning "${article.title}" maqolangizni yoqtirdi.`,
                    link: `/articles/${article.id}`,
                    pushTitle: 'Yangi like'
                });
            }
        }
        const updated = await getArticleById(article.id);
        res.json({ success: true, isLiked: !alreadyLiked, likeCount: updated.like_count });
    } catch (err) {
        console.error('api/articles/:id/like error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/articles/:id/report', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const article = await getArticleById(req.params.id);
        if (!article) return res.status(404).json({ error: 'Maqola topilmadi' });

        const reporter = await getUserById(req.session.userId);
        const { reason } = req.body;
        const wasNew = await createArticleReport(article.id, req.session.userId, (reason || '').trim());

        if (wasNew) {
            const text =
                `🚩 <b>Maqola shikoyati</b>\n\n` +
                `<b>Maqola:</b> ${escapeHtmlForTelegram(article.title)} (ID: ${article.id})\n` +
                `<b>Muallif:</b> @${escapeHtmlForTelegram(article.author_username)}\n` +
                `<b>Shikoyat qildi:</b> @${escapeHtmlForTelegram(reporter.username)}\n` +
                (reason ? `<b>Sabab:</b> ${escapeHtmlForTelegram(reason)}\n` : '') +
                `\nO'chirish va muallifga ogohlantirish berish uchun: <code>/delete_article ${article.id}</code>`;
            await sendTelegramMessage(text);
        }

        res.json({ success: true });
    } catch (err) {
        console.error('api/articles/:id/report error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---------- Events ----------
const ADMIN_SECRET = secretFromEnv('ADMIN_SECRET');
const SITE_URL = process.env.SITE_URL || 'https://birmillat.uz';

app.get('/api/events', async (req, res) => {
    try {
        const category = (req.query.category || '').trim();
        const events = await getApprovedEvents(category || null);
        res.json(events);
    } catch (err) {
        console.error('api/events error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/events/past', async (req, res) => {
    try {
        const category = (req.query.category || '').trim();
        const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 24, 1), 50);
        const events = await getPastEvents(category || null, limit);
        const withManagerFlag = await Promise.all(events.map(async ev => ({
            ...ev,
            isCreator: !!req.session.userId && ev.creator_id === req.session.userId,
            isManager: req.session.userId ? await isEventManager(ev.id, req.session.userId) : false
        })));
        res.json(withManagerFlag);
    } catch (err) {
        console.error('api/events/past error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/events/:id/recap', upload.single('photo'), async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const event = await getEventById(req.params.id);
        if (!event) return res.status(404).json({ error: 'Tadbir topilmadi' });
        if (event.creator_id !== req.session.userId) {
            return res.status(403).json({ error: "Faqat tadbir yaratuvchisi hisobot qo'sha oladi" });
        }
        if (event.event_date > Date.now()) {
            return res.status(400).json({ error: "Tadbir hali bo'lib o'tmagan" });
        }
        const recapNote = (req.body.note || '').trim().slice(0, 1000);
        let recapImageUrl = event.recap_image_url || null;
        if (req.file) {
            const uploadResult = await uploadImage(req.file.buffer);
            if (!uploadResult.ok) return res.status(500).json({ error: uploadResult.error });
            recapImageUrl = uploadResult.url;
        }
        if (!recapImageUrl && !recapNote) {
            return res.status(400).json({ error: 'Rasm yoki matn kiriting' });
        }
        await setEventRecap(event.id, { recapImageUrl, recapNote: recapNote || null });
        res.json({ success: true, recapImageUrl, recapNote });
    } catch (err) {
        console.error('api/events/:id/recap error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/events/:id', async (req, res) => {
    try {
        const event = await getEventById(req.params.id);
        if (!event || event.status !== 'approved') {
            return res.status(404).json({ error: 'Tadbir topilmadi' });
        }
        const attendees = await getEventAttendees(event.id);
        const isAttending = req.session.userId ? await isUserAttending(event.id, req.session.userId) : false;
        const coordinators = await getEventCoordinators(event.id);
        const isManager = req.session.userId ? await isEventManager(event.id, req.session.userId) : false;
        const myCheckin = req.session.userId ? await getEventCheckinByUser(event.id, req.session.userId) : null;
        let myCertPreference = null;
        let myAvailableChannels = { email: false, telegram: false };
        let myFullName = null, suggestedFullName = '', myCertificateIssued = false;
        if (req.session.userId) {
            const myAttendeeRow = await db.execute({
                sql: 'SELECT certificate_delivery, full_name FROM event_attendees WHERE event_id = ? AND user_id = ?',
                args: [event.id, req.session.userId]
            });
            myCertPreference = myAttendeeRow.rows[0] ? myAttendeeRow.rows[0].certificate_delivery : null;
            myFullName = myAttendeeRow.rows[0] ? (myAttendeeRow.rows[0].full_name || null) : null;
            const me = await getUserById(req.session.userId);
            myAvailableChannels = { email: !!(me && me.email), telegram: !!(me && me.telegram_chat_id) };
            // Pre-fill the registration form: the name they used last time, else their profile name if it looks like a full name.
            const prevName = await db.execute({
                sql: 'SELECT full_name FROM event_attendees WHERE user_id = ? AND full_name IS NOT NULL ORDER BY joined_at DESC LIMIT 1',
                args: [req.session.userId]
            });
            if (prevName.rows[0]) suggestedFullName = prevName.rows[0].full_name;
            else if (me && normalizeFullName(me.name).ok) suggestedFullName = normalizeFullName(me.name).value;
            const issued = await db.execute({
                sql: 'SELECT 1 FROM certificates WHERE event_id = ? AND user_id = ? LIMIT 1',
                args: [event.id, req.session.userId]
            });
            myCertificateIssued = issued.rows.length > 0;
        }
        let registrationQuestions = [];
        try { registrationQuestions = event.registration_questions ? JSON.parse(event.registration_questions) : []; } catch (e) {}
        res.json({
            ...event,
            registrationQuestions,
            // Registration answers and real names belong to the organizing team only.
            attendees: isManager ? attendees : attendees.map(({ answers, full_name, ...publicInfo }) => publicInfo),
            isAttending,
            isCreator: !!req.session.userId && event.creator_id === req.session.userId,
            isManager,
            coordinators: coordinators.map(c => ({
                id: c.id, username: c.username, name: c.name, photoUrl: c.photo_url, roleLabel: c.role_label
            })),
            myCheckin: myCheckin ? { token: myCheckin.token, status: myCheckin.status } : null,
            myCertPreference,
            myAvailableChannels,
            myFullName,
            suggestedFullName,
            myCertificateIssued
        });
    } catch (err) {
        console.error('api/events/:id error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/events', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const { title, description, category, mode, location, eventDate, capacity, socialLink, mapLink, planLink, registrationQuestions } = req.body;
        if (!title || !title.trim()) {
            return res.status(400).json({ error: 'Tadbir nomi kerak' });
        }
        if (!eventDate) {
            return res.status(400).json({ error: 'Sana kerak' });
        }
        const parsedDate = new Date(eventDate).getTime();
        if (isNaN(parsedDate)) {
            return res.status(400).json({ error: 'Sana noto‘g‘ri' });
        }
        const cleanQuestions = sanitizeRegistrationQuestions(registrationQuestions);
        if (cleanQuestions === null) {
            return res.status(400).json({ error: "Ro'yxatdan o'tish savollari noto'g'ri (har biri matn bo'lishi va 10 tadan oshmasligi kerak)" });
        }
        const cleanSocialLink = (socialLink || '').trim();
        if (cleanSocialLink && !/^https?:\/\//i.test(cleanSocialLink)) {
            return res.status(400).json({ error: "Ijtimoiy tarmoq havolasi http:// yoki https:// bilan boshlanishi kerak" });
        }
        const cleanMapLink = (mapLink || '').trim();
        if (cleanMapLink && !/^https?:\/\//i.test(cleanMapLink)) {
            return res.status(400).json({ error: "Google Maps havolasi http:// yoki https:// bilan boshlanishi kerak" });
        }
        const cleanPlanLink = (planLink || '').trim();
        if (cleanPlanLink && !/^https?:\/\//i.test(cleanPlanLink)) {
            return res.status(400).json({ error: "Reja havolasi http:// yoki https:// bilan boshlanishi kerak" });
        }

        const creator = await getUserById(req.session.userId);
        const eventId = await createEvent({
            creatorId: req.session.userId,
            title: title.trim(),
            description: (description || '').trim(),
            category: category || 'Boshqa',
            mode: mode === 'online' ? 'online' : 'in_person',
            location: (location || '').trim(),
            eventDate: parsedDate,
            capacity: capacity ? parseInt(capacity, 10) : null,
            socialLink: cleanSocialLink || null,
            mapLink: cleanMapLink || null,
            planLink: cleanPlanLink || null,
            registrationQuestions: cleanQuestions
        });

        const dateStr = formatUzDateServer(parsedDate);

        const text =
            `🗓 <b>Yangi tadbir so'rovi</b>\n\n` +
            `<b>Sarlavha:</b> ${escapeHtmlForTelegram(title)}\n` +
            `<b>Muallif:</b> @${escapeHtmlForTelegram(creator.username)}\n` +
            `<b>Kategoriya:</b> ${escapeHtmlForTelegram(category || 'Boshqa')}\n` +
            `<b>Sana:</b> ${dateStr}\n` +
            `<b>Joylashuv:</b> ${escapeHtmlForTelegram(location || '—')}\n` +
            (description ? `<b>Tavsif:</b> ${escapeHtmlForTelegram(description)}\n\n` : '\n') +
            `Qaror qabul qilish uchun pastdagi tugmalardan birini bosing 👇`;

        // Buttons instead of links: nothing secret travels in a URL any more.
        await sendTelegramMessage(text, {
            inline_keyboard: [[
                { text: '✅ Tasdiqlash', callback_data: `evt:approve:${eventId}` },
                { text: '❌ Rad etish', callback_data: `evt:reject:${eventId}` }
            ]]
        });
        res.json({ success: true });
    } catch (err) {
        console.error('api/events create error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.put('/api/events/:id', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const event = await getEventById(req.params.id);
        if (!event) return res.status(404).json({ error: 'Tadbir topilmadi' });
        if (event.creator_id !== req.session.userId) {
            return res.status(403).json({ error: "Faqat tadbir yaratuvchisi uni tahrirlashi mumkin" });
        }

        const { title, description, category, mode, location, eventDate, capacity, socialLink, mapLink, planLink, registrationQuestions } = req.body;
        if (!title || !title.trim()) {
            return res.status(400).json({ error: 'Tadbir nomi kerak' });
        }
        if (!eventDate) {
            return res.status(400).json({ error: 'Sana kerak' });
        }
        const parsedDate = new Date(eventDate).getTime();
        if (isNaN(parsedDate)) {
            return res.status(400).json({ error: 'Sana noto‘g‘ri' });
        }
        const cleanQuestions = sanitizeRegistrationQuestions(registrationQuestions);
        if (cleanQuestions === null) {
            return res.status(400).json({ error: "Ro'yxatdan o'tish savollari noto'g'ri (har biri matn bo'lishi va 10 tadan oshmasligi kerak)" });
        }
        const cleanSocialLink = (socialLink || '').trim();
        if (cleanSocialLink && !/^https?:\/\//i.test(cleanSocialLink)) {
            return res.status(400).json({ error: "Ijtimoiy tarmoq havolasi http:// yoki https:// bilan boshlanishi kerak" });
        }
        const cleanMapLink = (mapLink || '').trim();
        if (cleanMapLink && !/^https?:\/\//i.test(cleanMapLink)) {
            return res.status(400).json({ error: "Google Maps havolasi http:// yoki https:// bilan boshlanishi kerak" });
        }
        const cleanPlanLink = (planLink || '').trim();
        if (cleanPlanLink && !/^https?:\/\//i.test(cleanPlanLink)) {
            return res.status(400).json({ error: "Reja havolasi http:// yoki https:// bilan boshlanishi kerak" });
        }

        await updateEvent(req.params.id, {
            title: title.trim(),
            description: (description || '').trim(),
            category: category || 'Boshqa',
            mode: mode === 'online' ? 'online' : 'in_person',
            location: (location || '').trim(),
            eventDate: parsedDate,
            capacity: capacity ? parseInt(capacity, 10) : null,
            socialLink: cleanSocialLink || null,
            mapLink: cleanMapLink || null,
            planLink: cleanPlanLink || null,
            registrationQuestions: cleanQuestions
        });

        res.json({ success: true });
    } catch (err) {
        console.error('api/events update error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/events/:id/registration-gate', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const gate = await getEventRegistrationGate(req.session.userId);
        res.json(gate);
    } catch (err) {
        console.error('api/events/:id/registration-gate error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/profile/confirm-channel-follow', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        await db.execute({ sql: 'UPDATE users SET followed_channel_at = ? WHERE id = ?', args: [Date.now(), req.session.userId] });
        res.json({ success: true });
    } catch (err) {
        console.error('api/profile/confirm-channel-follow error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/events/:id/join', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const event = await getEventById(req.params.id);
        if (!event || event.status !== 'approved') {
            return res.status(404).json({ error: 'Tadbir topilmadi' });
        }
        const gate = await getEventRegistrationGate(req.session.userId);
        if (!gate.ready) {
            return res.status(403).json({ error: "Ro'yxatdan o'tish uchun avval bildirishnoma va kanal shartlarini bajaring", gate });
        }
        const joinNameCheck = normalizeFullName(req.body && req.body.fullName);
        if (!joinNameCheck.ok) return res.status(400).json({ error: joinNameCheck.error });
        await joinEvent(event.id, req.session.userId, null, joinNameCheck.value);
        if (event.creator_id !== req.session.userId) {
            const joiner = await getUserById(req.session.userId);
            notifyUser(event.creator_id, {
                type: 'event_join',
                content: `🎉 @${joiner.username} "${event.title}" tadbiringizga qo'shildi.`,
                link: `/events/${event.id}`,
                pushTitle: 'Yangi qatnashuvchi'
            });
        }
        res.json({ success: true });
    } catch (err) {
        console.error('api/events/:id/join error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/events/:id/leave', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        await leaveEvent(req.params.id, req.session.userId);
        res.json({ success: true });
    } catch (err) {
        console.error('api/events/:id/leave error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---------- RSVP with attendance confirmation + captcha + QR pass ----------
// Flow: person clicks "Qatnashish" -> confirms yes/no to "will you actually be
// there" -> if yes, solves a Turnstile challenge (so the QR-minting step can't
// be spammed) -> we create the attendee record + a one-time check-in token,
// and the frontend renders that token as a QR code.
app.post('/api/events/:id/rsvp', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const event = await getEventById(req.params.id);
        if (!event || event.status !== 'approved') {
            return res.status(404).json({ error: 'Tadbir topilmadi' });
        }
        if (event.event_date < Date.now()) {
            return res.status(400).json({ error: "Bu tadbir allaqachon bo'lib o'tgan" });
        }

        const { willAttend, turnstileToken, answers } = req.body;

        if (!willAttend) {
            await leaveEvent(event.id, req.session.userId);
            return res.json({ success: true, willAttend: false });
        }

        // Full name is mandatory for every event: it is written on the certificate automatically.
        const nameCheck = normalizeFullName(req.body.fullName);
        if (!nameCheck.ok) return res.status(400).json({ error: nameCheck.error });

        const gate = await getEventRegistrationGate(req.session.userId);
        if (!gate.ready) {
            return res.status(403).json({ error: "Ro'yxatdan o'tish uchun avval bildirishnoma va kanal shartlarini bajaring", gate });
        }

        let registrationQuestions = [];
        try { registrationQuestions = event.registration_questions ? JSON.parse(event.registration_questions) : []; } catch (e) {}
        const cleanAnswers = {};
        for (const q of registrationQuestions) {
            const raw = answers ? answers[q.id] : undefined;
            const type = q.type || 'text';
            let val = '';
            if (type === 'checkbox') {
                // Several options may be ticked; only real options are kept.
                const picked = (Array.isArray(raw) ? raw : (raw ? [raw] : []))
                    .map(v => String(v).trim())
                    .filter(v => (q.options || []).includes(v));
                val = [...new Set(picked)].join(', ');
            } else if (type === 'choice' || type === 'dropdown') {
                const v = (raw ? String(raw) : '').trim();
                if (v && !(q.options || []).includes(v)) {
                    return res.status(400).json({ error: `"${q.label}" savoliga noto'g'ri javob tanlandi` });
                }
                val = v;
            } else {
                val = (raw ? String(raw) : '').trim().slice(0, type === 'paragraph' ? 1000 : 300);
            }
            if (q.required && !val) {
                return res.status(400).json({ error: `"${q.label}" savoliga javob berish shart` });
            }
            if (val) cleanAnswers[q.id] = val;
        }

        const alreadyAttending = await isUserAttending(event.id, req.session.userId);
        if (!alreadyAttending && event.capacity) {
            const attendees = await getEventAttendees(event.id);
            if (attendees.length >= event.capacity) {
                return res.status(400).json({ error: "Afsuski, joylar tugagan" });
            }
        }

        const captchaOk = await verifyTurnstile(turnstileToken, req.ip);
        if (!captchaOk) {
            return res.status(400).json({ error: "Tekshiruvdan o'ta olmadingiz. Qaytadan urinib ko'ring." });
        }

        await joinEvent(event.id, req.session.userId, registrationQuestions.length ? cleanAnswers : null, nameCheck.value);
        const checkin = await createEventCheckin(event.id, req.session.userId);

        if (!alreadyAttending && event.creator_id !== req.session.userId) {
            const joiner = await getUserById(req.session.userId);
            notifyUser(event.creator_id, {
                type: 'event_join',
                content: `🎉 @${joiner.username} "${event.title}" tadbiringizga qo'shildi.`,
                link: `/events/${event.id}`,
                pushTitle: 'Yangi qatnashuvchi'
            });
        }

        res.json({ success: true, willAttend: true, token: checkin.token });
    } catch (err) {
        console.error('api/events/:id/rsvp error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---------- Organizer: cancel or delete their own event ----------
app.put('/api/events/:id/full-name', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const attending = await isUserAttending(req.params.id, req.session.userId);
        if (!attending) return res.status(400).json({ error: "Siz bu tadbirga ro'yxatdan o'tmagansiz" });
        const check = normalizeFullName(req.body && req.body.fullName);
        if (!check.ok) return res.status(400).json({ error: check.error });
        const issued = await db.execute({
            sql: 'SELECT 1 FROM certificates WHERE event_id = ? AND user_id = ? LIMIT 1',
            args: [req.params.id, req.session.userId]
        });
        if (issued.rows.length > 0) {
            return res.status(409).json({ error: "Sertifikatingiz allaqachon berilgan, ismni endi o'zgartirib bo'lmaydi. Yordam botiga yozing." });
        }
        await db.execute({
            sql: 'UPDATE event_attendees SET full_name = ? WHERE event_id = ? AND user_id = ?',
            args: [check.value, req.params.id, req.session.userId]
        });
        res.json({ success: true, fullName: check.value });
    } catch (err) {
        console.error('api/events/:id/full-name error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---------- Organizer certificate editor ----------
// An organizer uploads their own certificate design, places the name, picks a font and colour, and sends it to
// the admin ("submitted"). Sending the certificates to attendees stays an admin action (/sertifikat in the bot).
const CERT_SAMPLE_NAME = 'Aliyev Vali';
const CERT_SAMPLE_LONG_NAME = 'Abdurahmonov Muhammadjon Sherzod o‘g‘li';
const CERT_PREVIEW_CODE = 'BM-7K3QX9WD';

// Reads width/height from the first bytes of a PNG / JPEG / WebP file, so an absurdly large image can be refused
// BEFORE it is decoded into memory. Returns { w, h, type } or null if it is not one of those formats.
function readImageSize(buf) {
    if (!Buffer.isBuffer(buf)) return null;
    if (buf.length > 24 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4E && buf[3] === 0x47) {
        return { w: buf.readUInt32BE(16), h: buf.readUInt32BE(20), type: 'png' };
    }
    if (buf.length > 4 && buf[0] === 0xFF && buf[1] === 0xD8) {
        let i = 2;
        while (i + 9 < buf.length) {
            if (buf[i] !== 0xFF) { i++; continue; }
            const marker = buf[i + 1];
            if (marker === 0xFF) { i++; continue; }
            if (marker === 0xD8 || marker === 0x01 || (marker >= 0xD0 && marker <= 0xD7)) { i += 2; continue; }
            const len = buf.readUInt16BE(i + 2);
            if (marker >= 0xC0 && marker <= 0xCF && marker !== 0xC4 && marker !== 0xC8 && marker !== 0xCC) {
                return { w: buf.readUInt16BE(i + 7), h: buf.readUInt16BE(i + 5), type: 'jpeg' };
            }
            i += 2 + len;
        }
        return null;
    }
    if (buf.length > 30 && buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP') {
        const kind = buf.toString('ascii', 12, 16);
        if (kind === 'VP8X') return { w: 1 + buf.readUIntLE(24, 3), h: 1 + buf.readUIntLE(27, 3), type: 'webp' };
        if (kind === 'VP8 ') return { w: buf.readUInt16LE(26) & 0x3fff, h: buf.readUInt16LE(28) & 0x3fff, type: 'webp' };
        if (kind === 'VP8L') { const b = buf.readUInt32LE(21); return { w: (b & 0x3fff) + 1, h: ((b >> 14) & 0x3fff) + 1, type: 'webp' }; }
    }
    return null;
}

function certTemplateToJson(row) {
    if (!row) return null;
    return {
        id: Number(row.id),
        imageUrl: row.image_url,
        x: Number(row.name_x_pct),
        y: Number(row.name_y_pct),
        size: Number(row.name_size_pct) || certRender.LAYOUT.defaultSizePct,
        color: certRender.normalizeColor(row.name_color) || certRender.DEFAULT_COLOR,
        font: certRender.isValidFontKey(row.font) ? row.font : certRender.DEFAULT_FONT,
        status: row.status === 'submitted' ? 'submitted' : 'draft',
        updatedAt: row.updated_at ? Number(row.updated_at) : null
    };
}

// Rounds to 1 decimal and keeps the value inside [lo, hi]; null if it is not a number.
function clampNum(value, lo, hi) {
    const n = Number(value);
    if (value === null || value === '' || !Number.isFinite(n)) return null;
    return Math.round(Math.min(hi, Math.max(lo, n)) * 10) / 10;
}

// Every editor endpoint: must be logged in, the event must exist, and the person must manage it
// (creator or team member, the same rule as the ticket scanner).
async function certEditorContext(req, res) {
    res.set('Cache-Control', 'no-store');
    if (!req.session.userId) { res.status(401).json({ error: 'Unauthorized' }); return null; }
    const eventId = Number(req.params.id);
    const event = Number.isInteger(eventId) ? await getEventById(eventId) : null;
    if (!event) { res.status(404).json({ error: 'Tadbir topilmadi' }); return null; }
    if (!(await isEventManager(eventId, req.session.userId))) { res.status(403).json({ error: 'Ruxsat yo‘q' }); return null; }
    if (!certRender.isAvailable()) {
        res.status(503).json({ error: 'Sertifikat muharriri hozircha mavjud emas. Birozdan so‘ng urinib ko‘ring.', unavailable: true });
        return null;
    }
    return { event, eventId, userId: req.session.userId };
}

// Checked BEFORE the file is read into memory, so a stranger cannot make the server buffer 12 MB uploads.
function certUploadGate(req, res, next) {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    next();
}
function certImageUpload(req, res, next) {
    certUpload.single('image')(req, res, (err) => {
        if (!err) return next();
        const tooBig = err.code === 'LIMIT_FILE_SIZE';
        res.status(400).json({ error: tooBig ? 'Rasm 12 MB dan oshmasligi kerak' : 'Faylni yuklab bo‘lmadi' });
    });
}
const certUserKey = (req) => String(req.session.userId || clientIp(req));

app.get('/api/events/:id/certificate-template', async (req, res) => {
    const c = await certEditorContext(req, res);
    if (!c) return;
    try {
        const tpl = await getEventCertificateTemplate(c.eventId);
        const { checkedIn, pending } = await getCertificateRecipients(c.eventId);
        res.json({
            event: { id: c.event.id, title: c.event.title },
            template: certTemplateToJson(tpl),
            fonts: certRender.CERT_FONTS.map(f => ({ key: f.key, label: f.label, family: f.family, url: '/fonts/' + f.file })),
            colors: certRender.CERT_COLORS,
            layout: certRender.LAYOUT,
            defaults: { x: 50, y: 50, size: certRender.LAYOUT.defaultSizePct, color: certRender.DEFAULT_COLOR, font: certRender.DEFAULT_FONT },
            samples: { short: CERT_SAMPLE_NAME, long: CERT_SAMPLE_LONG_NAME },
            stats: { checkedIn: checkedIn.length, pending: pending.length }
        });
    } catch (err) {
        console.error('api/events/:id/certificate-template GET error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// Upload (or replace) the design image. The position/font/colour the organizer already chose are kept on replace.
app.post('/api/events/:id/certificate-template/image', certUploadGate,
    limit('cert-tpl-upload', 12, 60 * 60 * 1000, certUserKey), certImageUpload, async (req, res) => {
    const c = await certEditorContext(req, res);
    if (!c) return;
    try {
        const buf = req.file && req.file.buffer;
        if (!buf) return res.status(400).json({ error: 'Rasm tanlanmadi' });
        const size = readImageSize(buf);
        if (!size) return res.status(400).json({ error: 'Faqat JPG, PNG yoki WEBP rasm yuklang' });
        if (Math.min(size.w, size.h) < 500) return res.status(400).json({ error: 'Rasm juda kichik (kamida 500 piksel bo‘lsin)' });
        if (size.w * size.h > 36e6) return res.status(400).json({ error: 'Rasm juda katta (36 megapikseldan oshmasin)' });

        // Decoding proves it is a real image; a design larger than 4200 px on its long side is scaled down.
        let finalBuf;
        try { finalBuf = (await runCertificateJob(() => certRender.inspectTemplate(buf, { maxSide: 4200 }))).buffer; }
        catch (e) { return res.status(400).json({ error: 'Rasmni o‘qib bo‘lmadi. Boshqa fayl bilan urinib ko‘ring.' }); }

        const up = await uploadImage(finalBuf);
        if (!up.ok) return res.status(502).json({ error: 'Rasmni saqlab bo‘lmadi. Birozdan so‘ng urinib ko‘ring.' });

        const existing = await getEventCertificateTemplate(c.eventId);
        if (existing) {
            await replaceEventTemplateImage(existing.id, up.url);
        } else {
            await createCertificateTemplate({
                name: `${c.event.title} — sertifikat`.slice(0, 120), imageUrl: up.url,
                nameXPct: 50, nameYPct: 50, nameSizePct: certRender.LAYOUT.defaultSizePct,
                nameColor: certRender.DEFAULT_COLOR, font: certRender.DEFAULT_FONT,
                eventId: c.eventId, createdBy: c.userId, status: 'draft'
            });
        }
        certTemplateCache.set(up.url, finalBuf);   // the next preview needs no download
        res.json({ template: certTemplateToJson(await getEventCertificateTemplate(c.eventId)) });
    } catch (err) {
        console.error('certificate-template image error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// Save position / size / colour / font. A real change turns a "submitted" design back into a draft,
// because the admin approved a different-looking one.
app.put('/api/events/:id/certificate-template', limit('cert-tpl-save', 120, 60 * 60 * 1000, certUserKey), async (req, res) => {
    const c = await certEditorContext(req, res);
    if (!c) return;
    try {
        const b = req.body || {};
        const x = clampNum(b.x, 0, 100), y = clampNum(b.y, 0, 100);
        const size = clampNum(b.size, certRender.LAYOUT.minSizePct, certRender.LAYOUT.maxSizePct);
        const color = certRender.normalizeColor(b.color);
        if (x === null || y === null || size === null) return res.status(400).json({ error: 'Noto‘g‘ri qiymat' });
        if (!color) return res.status(400).json({ error: 'Rang noto‘g‘ri' });
        if (!certRender.isValidFontKey(b.font)) return res.status(400).json({ error: 'Shrift noto‘g‘ri' });

        const tpl = await getEventCertificateTemplate(c.eventId);
        if (!tpl) return res.status(404).json({ error: 'Avval sertifikat rasmini yuklang' });
        const cur = certTemplateToJson(tpl);
        const changed = Math.abs(cur.x - x) > 0.04 || Math.abs(cur.y - y) > 0.04 || Math.abs(cur.size - size) > 0.04 ||
            cur.color !== color || cur.font !== b.font;
        await saveEventTemplateStyle(tpl.id, {
            nameXPct: x, nameYPct: y, nameSizePct: size, nameColor: color, font: b.font,
            status: changed ? 'draft' : cur.status
        });
        res.json({ template: certTemplateToJson(await getEventCertificateTemplate(c.eventId)) });
    } catch (err) {
        console.error('certificate-template PUT error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// The exact result, drawn by the same code that makes the real certificates (with a sample name), without saving.
app.post('/api/events/:id/certificate-template/preview', limit('cert-tpl-preview', 40, 10 * 60 * 1000, certUserKey), async (req, res) => {
    const c = await certEditorContext(req, res);
    if (!c) return;
    try {
        const tpl = await getEventCertificateTemplate(c.eventId);
        if (!tpl) return res.status(404).json({ error: 'Avval sertifikat rasmini yuklang' });
        const b = req.body || {};
        const cur = certTemplateToJson(tpl);
        const x = clampNum(b.x, 0, 100), y = clampNum(b.y, 0, 100);
        const size = clampNum(b.size, certRender.LAYOUT.minSizePct, certRender.LAYOUT.maxSizePct);
        const sample = typeof b.sample === 'string' && b.sample.trim() ? b.sample.trim().slice(0, 80) : CERT_SAMPLE_NAME;
        const file = await generateCertificateFile(tpl.image_url, sample,
            x === null ? cur.x : x, y === null ? cur.y : y, CERT_PREVIEW_CODE, {
                sizePct: size === null ? cur.size : size,
                color: certRender.normalizeColor(b.color) || cur.color,
                font: certRender.isValidFontKey(b.font) ? b.font : cur.font,
                maxSide: 1400, jpeg: true, jpegQuality: 88
            });
        res.set({ 'Content-Type': file.mime, 'Cache-Control': 'no-store' });
        res.send(file.buffer);
    } catch (err) {
        console.error('certificate-template preview error:', err);
        res.status(500).json({ error: 'Namunani tayyorlab bo‘lmadi. Qaytadan urinib ko‘ring.' });
    }
});

// "I'm done": marks the design ready and tells the admin, with a picture of it and a button to send.
app.post('/api/events/:id/certificate-template/submit', limit('cert-tpl-submit', 6, 60 * 60 * 1000, certUserKey), async (req, res) => {
    const c = await certEditorContext(req, res);
    if (!c) return;
    try {
        const tpl = await getEventCertificateTemplate(c.eventId);
        if (!tpl) return res.status(404).json({ error: 'Avval sertifikat rasmini yuklang' });
        if (tpl.status === 'submitted') return res.json({ template: certTemplateToJson(tpl), alreadySubmitted: true });

        await setCertificateTemplateStatus(tpl.id, 'submitted');
        const fresh = await getEventCertificateTemplate(c.eventId);
        const cur = certTemplateToJson(fresh);

        // Tell the admin. A failure here must not undo the organizer's submission: the design still shows up
        // (with a star) in the admin's /sertifikat list for this event.
        try {
            const organizer = await getUserById(c.userId);
            const { checkedIn, pending } = await getCertificateRecipients(c.eventId);
            const file = await generateCertificateFile(fresh.image_url, CERT_SAMPLE_NAME, cur.x, cur.y, CERT_PREVIEW_CODE, {
                sizePct: cur.size, color: cur.color, font: cur.font, maxSide: 1400, jpeg: true, jpegQuality: 88
            });
            const caption =
                `🎓 <b>Yangi sertifikat dizayni</b>\n\n` +
                `Tadbir: <b>${escapeHtmlForTelegram(c.event.title)}</b> (ID ${c.event.id})\n` +
                `Tashkilotchi: @${escapeHtmlForTelegram(organizer ? organizer.username : '?')}\n` +
                `✅ Kirgan: ${checkedIn.length} · 📨 Hali yuborilmagan: ${pending.length}\n\n` +
                `Namuna yuqorida. Tugmani bosganingizda hali hech narsa yuborilmaydi — avval tasdiq so‘raladi.`;
            await sendToAllAdmins(chatId => sendTelegramPhotoTo(chatId, file.buffer, 'preview.jpg', caption, {
                inline_keyboard: [[{ text: '📤 Sertifikatlarni yuborish…', callback_data: `cert:tpl_select:${c.event.id}:${fresh.id}` }]]
            }));
        } catch (e) {
            console.error('Could not notify the admin about a submitted certificate design:', e);
        }
        res.json({ template: cur });
    } catch (err) {
        console.error('certificate-template submit error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/events/:id/certificate-delivery', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const method = req.body.method === 'email' ? 'email' : (req.body.method === 'telegram' ? 'telegram' : null);
        if (!method) return res.status(400).json({ error: "Usul 'telegram' yoki 'email' bo'lishi kerak" });

        const attending = await isUserAttending(req.params.id, req.session.userId);
        if (!attending) return res.status(400).json({ error: "Siz bu tadbirga ro'yxatdan o'tmagansiz" });

        const user = await getUserById(req.session.userId);
        if (method === 'email' && !user.email) {
            return res.status(400).json({ error: "Avval profilingizga email qo'shing" });
        }
        if (method === 'telegram' && !user.telegram_chat_id) {
            return res.status(400).json({ error: "Avval Telegram hisobingizni ulang" });
        }

        await setCertificateDeliveryPreference(req.params.id, req.session.userId, method);
        res.json({ success: true, method });
    } catch (err) {
        console.error('api/events/:id/certificate-delivery error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/events/:id/remind', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const event = await getEventById(req.params.id);
        if (!event) return res.status(404).json({ error: 'Tadbir topilmadi' });
        const canManage = await isEventManager(event.id, req.session.userId);
        if (!canManage) return res.status(403).json({ error: "Faqat tadbir tashkilotchilari eslatma yuborishi mumkin" });
        if (event.event_date < Date.now()) return res.status(400).json({ error: "Bu tadbir allaqachon bo'lib o'tgan" });

        const attendees = await getEventAttendees(event.id);
        const dateStr = formatUzDateServer(event.event_date);
        let sent = 0;
        for (const attendee of attendees) {
            if (attendee.id === req.session.userId) continue;
            notifyUser(attendee.id, {
                type: 'event_reminder',
                content: `⏰ Eslatma: "${event.title}" tadbiri ${dateStr} bo'lib o'tadi. Unutmang!`,
                link: `/events/${event.id}`,
                pushTitle: 'Tadbir eslatmasi'
            });
            sent++;
        }
        res.json({ success: true, sent });
    } catch (err) {
        console.error('api/events/:id/remind error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/events/:id/cancel', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const event = await getEventById(req.params.id);
        if (!event) return res.status(404).json({ error: 'Tadbir topilmadi' });
        if (event.creator_id !== req.session.userId) {
            return res.status(403).json({ error: 'Faqat tadbir muallifi bekor qila oladi' });
        }
        await setEventStatus(event.id, 'cancelled');

        const attendees = await getEventAttendees(event.id);
        attendees.forEach(a => {
            if (a.id && a.id !== req.session.userId) {
                notifyUser(a.id, {
                    type: 'event_cancelled',
                    content: `⚠️ "${event.title}" tadbiri tashkilotchi tomonidan bekor qilindi.`,
                    link: `/events`,
                    pushTitle: 'Tadbir bekor qilindi'
                });
            }
        });

        res.json({ success: true });
    } catch (err) {
        console.error('api/events/:id/cancel error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.delete('/api/events/:id', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const event = await getEventById(req.params.id);
        if (!event) return res.status(404).json({ error: 'Tadbir topilmadi' });
        if (event.creator_id !== req.session.userId) {
            return res.status(403).json({ error: 'Faqat tadbir muallifi o\'chira oladi' });
        }
        await deleteEventCascade(event.id);
        res.json({ success: true });
    } catch (err) {
        console.error('api/events/:id delete error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---------- Organizing team (coordinators) ----------
app.get('/api/events/:id/coordinators', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const coordinators = await getEventCoordinators(req.params.id);
        res.json(coordinators.map(c => ({
            id: c.id, username: c.username, name: c.name, photoUrl: c.photo_url, roleLabel: c.role_label
        })));
    } catch (err) {
        console.error('api/events/:id/coordinators error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/events/:id/coordinators', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const event = await getEventById(req.params.id);
        if (!event) return res.status(404).json({ error: 'Tadbir topilmadi' });
        if (event.creator_id !== req.session.userId) {
            return res.status(403).json({ error: 'Faqat tadbir muallifi jamoa a\'zosi qo\'sha oladi' });
        }
        const username = (req.body.username || '').replace(/^@/, '').trim();
        const roleLabel = (req.body.roleLabel || '').trim();
        if (!username || !roleLabel) {
            return res.status(400).json({ error: "Foydalanuvchi nomi va rol kerak" });
        }
        const user = await getUser(username);
        if (!user) return res.status(404).json({ error: "Bunday foydalanuvchi topilmadi" });
        if (user.id === event.creator_id) {
            return res.status(400).json({ error: "Bu foydalanuvchi allaqachon tadbir muallifi" });
        }
        await addEventCoordinator(event.id, user.id, roleLabel, req.session.userId);
        notifyUser(user.id, {
            type: 'event_coordinator',
            content: `✨ Sizni "${event.title}" tadbirida "${roleLabel}" sifatida jamoaga qo'shdilar.`,
            link: `/events/${event.id}`,
            pushTitle: 'Tadbir jamoasi'
        });
        res.json({ success: true });
    } catch (err) {
        if (String(err.message || '').includes('UNIQUE')) {
            return res.status(400).json({ error: 'Bu foydalanuvchi allaqachon jamoada' });
        }
        console.error('api/events/:id/coordinators create error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.delete('/api/events/:id/coordinators/:coordId', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const event = await getEventById(req.params.id);
        if (!event) return res.status(404).json({ error: 'Tadbir topilmadi' });
        if (event.creator_id !== req.session.userId) {
            return res.status(403).json({ error: 'Faqat tadbir muallifi jamoadan chiqara oladi' });
        }
        await removeEventCoordinator(req.params.coordId, event.id);
        res.json({ success: true });
    } catch (err) {
        console.error('api/events/:id/coordinators delete error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---------- Organizing team's gallery (featured content on the past-events tab) ----------
app.get('/api/events/:id/team-posts', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const posts = await getEventTeamPosts(req.params.id);
        res.json(posts.map(p => {
            let imageUrls = [];
            if (p.image_urls) {
                try { imageUrls = JSON.parse(p.image_urls); } catch (e) { imageUrls = []; }
            }
            if (!imageUrls.length && p.image_url) imageUrls = [p.image_url];
            return {
                id: p.id, imageUrls, caption: p.caption, createdAt: p.created_at,
                author: { username: p.username, name: p.name, photoUrl: p.photo_url }
            };
        }));
    } catch (err) {
        console.error('api/events/:id/team-posts error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/events/:id/team-posts', upload.array('photos', 10), async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const event = await getEventById(req.params.id);
        if (!event) return res.status(404).json({ error: 'Tadbir topilmadi' });
        const isManager = await isEventManager(event.id, req.session.userId);
        if (!isManager) return res.status(403).json({ error: "Faqat tashkilotchilar qo'sha oladi" });

        const caption = (req.body.caption || '').trim().slice(0, 1000);
        const files = req.files || [];
        const imageUrls = [];
        for (const file of files) {
            const uploadResult = await uploadImage(file.buffer);
            if (!uploadResult.ok) return res.status(500).json({ error: uploadResult.error });
            imageUrls.push(uploadResult.url);
        }
        if (!imageUrls.length && !caption) return res.status(400).json({ error: 'Rasm yoki matn kiriting' });

        const id = await createEventTeamPost(event.id, req.session.userId, imageUrls, caption);
        res.status(201).json({ success: true, id });
    } catch (err) {
        console.error('api/events/:id/team-posts create error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.delete('/api/events/:id/team-posts/:postId', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const event = await getEventById(req.params.id);
        if (!event) return res.status(404).json({ error: 'Tadbir topilmadi' });
        const isManager = await isEventManager(event.id, req.session.userId);
        if (!isManager) return res.status(403).json({ error: "Ruxsat yo'q" });
        await deleteEventTeamPost(req.params.postId, event.id);
        res.json({ success: true });
    } catch (err) {
        console.error('api/events/:id/team-posts delete error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---------- Participant feedback (lighter-weight, shown secondary to team posts) ----------
app.get('/api/events/:id/reviews', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const reviews = await getEventReviews(req.params.id);
        res.json(reviews.map(r => ({
            id: r.id, text: r.text, imageUrl: r.image_url, createdAt: r.created_at,
            author: { username: r.username, name: r.name, photoUrl: r.photo_url }
        })));
    } catch (err) {
        console.error('api/events/:id/reviews error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/events/:id/reviews', upload.single('photo'), async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const event = await getEventById(req.params.id);
        if (!event) return res.status(404).json({ error: 'Tadbir topilmadi' });
        if (event.event_date > Date.now()) {
            return res.status(400).json({ error: "Tadbir hali bo'lib o'tmagan" });
        }
        const attended = await isUserAttending(event.id, req.session.userId);
        if (!attended) return res.status(403).json({ error: "Faqat qatnashganlar fikr qoldira oladi" });

        const text = (req.body.text || '').trim().slice(0, 1000);
        let imageUrl = null;
        if (req.file) {
            const uploadResult = await uploadImage(req.file.buffer);
            if (!uploadResult.ok) return res.status(500).json({ error: uploadResult.error });
            imageUrl = uploadResult.url;
        }
        if (!text && !imageUrl) return res.status(400).json({ error: 'Fikr yoki rasm kiriting' });

        await upsertEventReview(event.id, req.session.userId, text, imageUrl);
        res.json({ success: true });
    } catch (err) {
        console.error('api/events/:id/reviews create error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---------- QR check-in: what a scanned pass resolves to ----------
// GET is intentionally low-detail for anyone who isn't the event's organizing
// team — scanning someone else's QR code (or just opening the link) should
// never leak their name to a stranger.
app.get('/api/checkin/:token', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const checkin = await getEventCheckinByToken(req.params.token);
        if (!checkin) return res.status(404).json({ error: 'Chipta topilmadi' });

        const isManager = await isEventManager(checkin.event_id, req.session.userId);
        const isOwner = checkin.user_id === req.session.userId;

        if (!isManager && !isOwner) {
            return res.json({ restricted: true, eventTitle: checkin.event_title });
        }

        res.json({
            restricted: false,
            status: checkin.status,
            eventId: checkin.event_id,
            eventTitle: checkin.event_title,
            eventDate: checkin.event_date,
            attendee: { username: checkin.username, name: checkin.name, photoUrl: checkin.photo_url },
            checkedInAt: checkin.checked_in_at,
            isManager,
            windowClosed: isEventOver({ event_date: checkin.event_date }),
            canCheckIn: isManager && !isEventOver({ event_date: checkin.event_date })
        });
    } catch (err) {
        console.error('api/checkin/:token GET error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/checkin/:token', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const checkin = await getEventCheckinByToken(req.params.token);
        if (!checkin) return res.status(404).json({ error: 'Chipta topilmadi' });

        const isManager = await isEventManager(checkin.event_id, req.session.userId);
        if (!isManager) return res.status(403).json({ error: "Faqat tashkilotchilar qabul qila oladi" });

        if (checkin.status === 'checked_in') {
            return res.json({
                success: true,
                alreadyUsed: true,
                attendee: { username: checkin.username, name: checkin.name, photoUrl: checkin.photo_url },
                checkedInAt: checkin.checked_in_at
            });
        }

        if (isEventOver({ event_date: checkin.event_date })) {
            return res.status(403).json({ error: "Tadbirdan 24 soat o'tgan - kirishni qayd etib bo'lmaydi", windowClosed: true });
        }

        await markCheckinAsUsed(req.params.token, req.session.userId);
        res.json({
            success: true,
            alreadyUsed: false,
            attendee: { username: checkin.username, name: checkin.name, photoUrl: checkin.photo_url }
        });
    } catch (err) {
        console.error('api/checkin/:token POST error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---------- Certificates: my list, download, public verification ----------
app.get('/api/my-certificates', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    res.set('Cache-Control', 'private, no-store');
    try {
        const rows = await getCertificatesForUser(req.session.userId);
        res.json(rows.map(c => ({
            code: c.code,
            recipientName: c.recipient_name,
            eventId: c.event_id,
            eventTitle: c.event_title,
            eventDate: c.event_date,
            issuedAt: c.created_at,
            imageUrl: c.image_url,
            verifyUrl: `${SITE_URL}/sertifikat/${c.code}`
        })));
    } catch (err) {
        console.error('api/my-certificates error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// Streams the image back as a real file download (the image itself lives on another domain, where the
// browser would just open it). Only the certificate's owner can use it.
app.get('/api/certificates/:code/download', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const code = normalizeCertificateCode(req.params.code);
        const cert = code ? await getCertificateByCode(code) : null;
        if (!cert || Number(cert.user_id) !== Number(req.session.userId)) return res.status(404).json({ error: 'Topilmadi' });
        const upstream = await fetch(cert.image_url);
        if (!upstream.ok) return res.status(502).json({ error: 'Rasmni yuklab bo\u2018lmadi' });
        const buffer = Buffer.from(await upstream.arrayBuffer());
        res.set({
            'Content-Type': upstream.headers.get('content-type') || 'image/png',
            'Content-Disposition': `attachment; filename="BirMillat-${cert.code}.png"`,
            'Cache-Control': 'private, no-store'
        });
        res.send(buffer);
    } catch (err) {
        console.error('api/certificates/:code/download error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// Public: anyone holding a certificate ID can confirm it is genuine. IDs are unguessable (31^8) and
// lookups are rate-limited, so this can't be used to browse or enumerate people.
const verifyHits = new Map();
function verifyRateOk(key) {
    const now = Date.now(), windowMs = 10 * 60 * 1000;
    const list = (verifyHits.get(key) || []).filter(t => now - t < windowMs);
    if (list.length >= 30) { verifyHits.set(key, list); return false; }
    list.push(now); verifyHits.set(key, list);
    return true;
}
setInterval(() => { const now = Date.now(); for (const [k, v] of verifyHits) if (!v.some(t => now - t < 600000)) verifyHits.delete(k); }, 600000).unref();

app.get('/api/verify-certificate/:code', async (req, res) => {
    res.set({ 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex' });
    try {
        if (!verifyRateOk(req.headers['cf-connecting-ip'] || req.ip)) {
            return res.status(429).json({ valid: false, error: "Juda ko'p urinish. Birozdan so'ng qayta urinib ko'ring." });
        }
        const code = normalizeCertificateCode(req.params.code);
        if (!code) return res.status(400).json({ valid: false, error: "Kod noto'g'ri formatda. Masalan: BM-7K3QX9WD" });
        const cert = await getCertificateByCode(code);
        if (!cert) return res.status(404).json({ valid: false });
        res.json({
            valid: true,
            code: cert.code,
            recipientName: cert.recipient_name,
            eventTitle: cert.event_title,
            eventDate: cert.event_date,
            issuedAt: cert.created_at,
            imageUrl: cert.image_url
        });
    } catch (err) {
        console.error('api/verify-certificate error:', err);
        res.status(500).json({ valid: false, error: 'Server error' });
    }
});

// ---------- Admin actions ----------
// Event approvals now arrive as buttons inside the Telegram message (see the 'evt:' callback), so no
// secret needs to travel in a URL. The older links keep working, but opening one only shows a
// confirmation page; nothing changes until its button is pressed (a POST). That way link previews,
// browser prefetching or a stray click cannot approve an event or delete an account.
function adminTokenOk(req) {
    const t = req.method === 'POST' ? (req.body && req.body.token) : req.query.token;
    return safeEqual(t, ADMIN_SECRET);
}

function adminConfirmPage(res, { title, detail, action, token, fields, button }) {
    res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', 'X-Robots-Tag': 'noindex' });
    const hidden = Object.entries(fields || {})
        .map(([k, v]) => `<input type="hidden" name="${htmlEsc(k)}" value="${htmlEsc(v)}">`).join('');
    res.send(`<!DOCTYPE html><html lang="uz"><head><meta charset="utf-8"><meta name="robots" content="noindex">
<meta name="referrer" content="no-referrer"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${htmlEsc(title)}</title></head>
<body style="font-family:system-ui,sans-serif;max-width:480px;margin:12vh auto;padding:0 1.2rem;">
<h2>${htmlEsc(title)}</h2><p>${detail}</p>
<form method="post" action="${htmlEsc(action)}"><input type="hidden" name="token" value="${htmlEsc(token)}">${hidden}
<button type="submit" style="padding:.8rem 1.4rem;font-size:1rem;cursor:pointer;">${htmlEsc(button)}</button></form>
</body></html>`);
}

// Approves or rejects an event and, on approval, announces it. Safe to call twice: an already
// approved event is not announced again.
async function applyEventDecision(eventId, decision) {
    const before = await getEventById(eventId);
    if (decision === 'approve') {
        await setEventStatus(eventId, 'approved');
        const event = await getEventById(eventId);
        const isPast = !!(event && event.event_date < Date.now());
        const dateStr = event ? formatUzDateServer(event.event_date) : '';
        const alreadyApproved = !!(before && before.status === 'approved');
        if (event && !isPast && !alreadyApproved) {
            broadcastPush({
                title: '📅 Yangi tadbir',
                body: `${event.title} — ${dateStr}`,
                link: `/events/${event.id}`
            }, event.creator_id);
            broadcastTelegram(
                `📅 <b>Yangi tadbir e'lon qilindi!</b>\n\n<b>${escapeHtmlForTelegram(event.title)}</b>\n${dateStr}\n\n${SITE_URL}/events/${event.id}`,
                event.creator_id
            );
        }
        return { event, isPast, dateStr };
    }
    await setEventStatus(eventId, 'rejected');
    return { event: await getEventById(eventId) };
}

for (const decision of ['approve', 'reject']) {
    app.get(`/admin/events/:id/${decision}`, async (req, res) => {
        if (!adminTokenOk(req)) return res.status(403).send('Forbidden');
        const event = await getEventById(req.params.id);
        if (!event) return res.status(404).send('Tadbir topilmadi');
        adminConfirmPage(res, {
            title: decision === 'approve' ? 'Tadbirni tasdiqlash' : 'Tadbirni rad etish',
            detail: `<b>${htmlEsc(event.title)}</b><br>${htmlEsc(formatUzDateServer(event.event_date))}`,
            action: `/admin/events/${encodeURIComponent(event.id)}/${decision}`,
            token: req.query.token,
            button: decision === 'approve' ? '✅ Tasdiqlash' : '❌ Rad etish'
        });
    });

    app.post(`/admin/events/:id/${decision}`, async (req, res) => {
        if (!adminTokenOk(req)) return res.status(403).send('Forbidden');
        const existing = await getEventById(req.params.id);
        if (!existing) return res.status(404).send('Tadbir topilmadi');
        res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
        const r = await applyEventDecision(req.params.id, decision);
        if (decision === 'reject') return res.send('❌ Tadbir rad etildi. Bu oynani yopishingiz mumkin.');
        res.send(
            `✅ Tadbir tasdiqlandi: <b>${htmlEsc(r.event ? r.event.title : '')}</b>\n` +
            `Sana: ${htmlEsc(r.dateStr)}\n\n` +
            (r.isPast
                ? `⚠️ Bu sana allaqachon o'tgan — tadbir "Tashkil qilingan tadbirlar" (o'tgan tadbirlar) bo'limida ko'rinadi, "Kelayotgan tadbirlar"da emas.`
                : `Tadbir "Kelayotgan tadbirlar" bo'limida darhol ko'rinadi.`) +
            `\n\nBu oynani yopishingiz mumkin.`
        );
    });
}

// Full account deletion — cleans up every table that references the user,
// not just the users row itself (unlike cleanup-unverified below, which is
// only for stuck unverified test accounts). Content the user created that
// other people depend on (events, articles, communities they own) is left
// alone rather than cascaded away, since deleting those would surprise
// other users; only their own personal data and memberships are removed.
app.get('/admin/delete-account', async (req, res) => {
    if (!adminTokenOk(req)) return res.status(403).send('Forbidden');
    const username = String(req.query.username || '').trim();
    if (!username) return res.send('Usage: ?token=...&username=...');
    adminConfirmPage(res, {
        title: 'Hisobni o‘chirish',
        detail: `<b>@${htmlEsc(username)}</b> hisobi va unga tegishli barcha shaxsiy ma'lumotlar o'chiriladi. Bu amalni qaytarib bo'lmaydi.`,
        action: '/admin/delete-account', token: req.query.token, fields: { username }, button: '🗑 O‘chirish'
    });
});

app.post('/admin/delete-account', async (req, res) => {
    if (!adminTokenOk(req)) return res.status(403).send('Forbidden');
    const username = String((req.body && req.body.username) || '').trim();
    if (!username) return res.send('Usage: username is required');

    const user = await getUser(username);
    if (!user) return res.send(`Foydalanuvchi "${htmlEsc(username)}" topilmadi.`);

    await deleteAccountData(user);

    res.set('Cache-Control', 'no-store');
    res.send(`✅ @${htmlEsc(username)} hisobi va unga tegishli barcha shaxsiy ma'lumotlar (xabarlar, a'zoliklar, kuzatishlar va h.k.) o'chirildi. Uning yaratgan tadbirlari/maqolalari/jamoalari tegilmadi.`);
});

// One-off cleanup tool for accounts stuck unverified from BEFORE the deferred-verification
// signup fix shipped. New registrations no longer create a users row until verification succeeds.
app.get('/admin/cleanup-unverified', async (req, res) => {
    if (!adminTokenOk(req)) return res.status(403).send('Forbidden');
    const username = String(req.query.username || '').trim();
    if (!username) return res.send('Usage: ?token=...&username=...');
    adminConfirmPage(res, {
        title: 'Tasdiqlanmagan hisobni o‘chirish',
        detail: `<b>@${htmlEsc(username)}</b> (faqat tasdiqlanmagan hisoblar uchun).`,
        action: '/admin/cleanup-unverified', token: req.query.token, fields: { username }, button: '🗑 O‘chirish'
    });
});

app.post('/admin/cleanup-unverified', async (req, res) => {
    if (!adminTokenOk(req)) return res.status(403).send('Forbidden');
    const username = String((req.body && req.body.username) || '').trim();
    if (!username) return res.send('Usage: username is required');

    const user = await getUser(username);
    if (!user) return res.send(`Foydalanuvchi "${htmlEsc(username)}" topilmadi.`);
    if (user.is_verified) {
        return res.send(`@${htmlEsc(username)} hisobi allaqachon tasdiqlangan — bu vosita orqali o'chirib bo'lmaydi.`);
    }

    await db.execute({ sql: 'DELETE FROM users WHERE id = ?', args: [user.id] });
    res.send(`@${htmlEsc(username)} (tasdiqlanmagan hisob) o'chirildi. Endi bu nom va email qaytadan ro'yxatdan o'tish uchun bo'sh.`);
});

// ---------- Communities ----------
app.get('/api/communities', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const category = (req.query.category || '').trim();
        const communities = await listCommunities(category || null);
        res.json(communities);
    } catch (err) {
        console.error('api/communities error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/communities', upload.single('image'), async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const { name, description, category } = req.body;
        if (!name || !name.trim()) {
            return res.status(400).json({ error: 'Jamoa nomi kerak' });
        }

        let imageUrl = null;
        if (req.file) {
            const uploadResult = await uploadImage(req.file.buffer);
            if (uploadResult.ok) imageUrl = uploadResult.url;
        }

        const id = await createCommunity(req.session.userId, {
            name: name.trim(),
            description: (description || '').trim(),
            category: category || 'Boshqa',
            imageUrl
        });
        res.json({ success: true, id });
    } catch (err) {
        console.error('api/communities create error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/communities/:id/image', upload.single('image'), async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const community = await getCommunityById(req.params.id);
        if (!community) return res.status(404).json({ error: 'Jamoa topilmadi' });
        if (community.creator_id !== req.session.userId) {
            return res.status(403).json({ error: "Faqat jamoa yaratuvchisi rasmni o'zgartirishi mumkin" });
        }
        if (!req.file) return res.status(400).json({ error: 'Rasm tanlanmadi' });

        const uploadResult = await uploadImage(req.file.buffer);
        if (!uploadResult.ok) return res.status(500).json({ error: uploadResult.error });

        await updateCommunityImage(req.params.id, uploadResult.url);
        res.json({ success: true, imageUrl: uploadResult.url });
    } catch (err) {
        console.error('api/communities/:id/image error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/communities/:id', async (req, res) => {
    try {
        const community = await getCommunityById(req.params.id);
        if (!community) return res.status(404).json({ error: 'Jamoa topilmadi' });

        const members = await getCommunityMembers(community.id);

        // Logged-out visitors get a preview only: no member list, no membership status.
        if (!req.session.userId) {
            return res.json({
                id: community.id,
                name: community.name,
                description: community.description,
                category: community.category,
                imageUrl: community.image_url,
                creatorUsername: community.creator_username,
                memberCount: members.length,
                isMember: false,
                isCreator: false,
                isPreview: true
            });
        }

        const isMember = await isCommunityMember(community.id, req.session.userId);
        const myRole = await getMemberRole(community.id, req.session.userId);
        const isCreator = community.creator_id === req.session.userId;
        const isAdmin = myRole === 'admin';

        res.json({
            ...community,
            imageUrl: community.image_url,
            members,
            memberCount: members.length,
            isMember,
            isCreator,
            isAdmin,
            canManage: isCreator || isAdmin,
            isPreview: false
        });
    } catch (err) {
        console.error('api/communities/:id error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/communities/:id/join', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const community = await getCommunityById(req.params.id);
        if (!community) return res.status(404).json({ error: 'Jamoa topilmadi' });
        await joinCommunity(community.id, req.session.userId);
        res.json({ success: true });
    } catch (err) {
        console.error('api/communities/:id/join error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/communities/:id/leave', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const community = await getCommunityById(req.params.id);
        if (!community) return res.status(404).json({ error: 'Jamoa topilmadi' });
        if (community.creator_id === req.session.userId) {
            return res.status(400).json({ error: "Jamoa yaratuvchisi chiqib ketolmaydi. Jamoani o'chirishingiz mumkin." });
        }
        await leaveCommunity(req.params.id, req.session.userId);
        res.json({ success: true });
    } catch (err) {
        console.error('api/communities/:id/leave error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/communities/:id/remove/:userId', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const community = await getCommunityById(req.params.id);
        if (!community) return res.status(404).json({ error: 'Jamoa topilmadi' });

        const canManage = await isCommunityAdminOrCreator(req.params.id, req.session.userId, community.creator_id);
        if (!canManage) {
            return res.status(403).json({ error: "Faqat jamoa yaratuvchisi yoki adminlar a'zolarni chiqarishi mumkin" });
        }
        if (Number(req.params.userId) === community.creator_id) {
            return res.status(400).json({ error: "Jamoa yaratuvchisini chiqarib bo'lmaydi" });
        }
        await removeCommunityMember(req.params.id, req.params.userId);
        res.json({ success: true });
    } catch (err) {
        console.error('api/communities/:id/remove error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/communities/:id/admins/:userId', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const community = await getCommunityById(req.params.id);
        if (!community) return res.status(404).json({ error: 'Jamoa topilmadi' });

        // Only the creator can promote/demote admins — admins can't promote other admins.
        if (community.creator_id !== req.session.userId) {
            return res.status(403).json({ error: "Faqat jamoa yaratuvchisi adminlarni tayinlashi mumkin" });
        }
        if (Number(req.params.userId) === community.creator_id) {
            return res.status(400).json({ error: "Jamoa yaratuvchisi allaqachon to'liq huquqlarga ega" });
        }

        const { action } = req.body; // 'promote' or 'demote'
        const newRole = action === 'promote' ? 'admin' : 'member';
        const success = await setMemberRole(req.params.id, req.params.userId, newRole);
        if (!success) return res.status(404).json({ error: "A'zo topilmadi" });

        res.json({ success: true, role: newRole });
    } catch (err) {
        console.error('api/communities/:id/admins error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/communities/:id/messages', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const isMember = await isCommunityMember(req.params.id, req.session.userId);
        if (!isMember) return res.status(403).json({ error: "Siz bu jamoaga a'zo emassiz" });

        const messages = await getCommunityMessages(req.params.id);
        res.json(messages.map(m => ({
            id: m.id,
            senderId: m.sender_id,
            senderUsername: m.username,
            senderName: m.name,
            senderPhoto: m.photo_url,
            content: m.content,
            createdAt: m.created_at,
            isMine: m.sender_id === req.session.userId,
            isDeleted: !!m.is_deleted,
            replyTo: m.reply_to_id ? {
                id: m.reply_to_id,
                content: m.reply_content,
                senderUsername: m.reply_username,
                senderName: m.reply_name
            } : null
        })));
    } catch (err) {
        console.error('api/communities/:id/messages error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ---------- Community chats inside the Messages inbox ----------
// Set to 0 to stop non-members from seeing a read-only preview of the latest messages.
const COMMUNITY_PREVIEW_LIMIT = 10;

// Every community the user belongs to, shaped like a conversation: last message + unread count.
app.get('/api/community-conversations', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const uid = req.session.userId;
        const communities = await db.execute({
            sql: `SELECT c.id, c.name, c.image_url,
                         (SELECT COUNT(*) FROM community_members WHERE community_id = c.id) AS member_count,
                         (SELECT MAX(id) FROM community_messages WHERE community_id = c.id) AS max_id,
                         rd.last_read_id AS last_read_id
                  FROM communities c
                  JOIN community_members cm ON cm.community_id = c.id AND cm.user_id = ?
                  LEFT JOIN community_reads rd ON rd.community_id = c.id AND rd.user_id = ?`,
            args: [uid, uid]
        });
        const out = [];
        for (const c of communities.rows) {
            const last = await db.execute({
                sql: `SELECT m.id, m.content, m.created_at, m.sender_id, COALESCE(m.is_deleted, 0) AS is_deleted, u.name, u.username
                      FROM community_messages m JOIN users u ON u.id = m.sender_id
                      WHERE m.community_id = ? ORDER BY m.created_at DESC, m.id DESC LIMIT 1`,
                args: [c.id]
            });
            let lastRead = c.last_read_id;
            if (lastRead === null || lastRead === undefined) {
                // First time this member is seen: existing history counts as read.
                lastRead = Number(c.max_id) || 0;
                await db.execute({
                    sql: `INSERT OR IGNORE INTO community_reads (community_id, user_id, last_read_id) VALUES (?, ?, ?)`,
                    args: [c.id, uid, lastRead]
                });
            }
            const unread = await db.execute({
                sql: `SELECT COUNT(*) AS n FROM community_messages
                      WHERE community_id = ? AND id > ? AND sender_id != ? AND COALESCE(is_deleted, 0) = 0`,
                args: [c.id, lastRead, uid]
            });
            const m = last.rows[0];
            out.push({
                id: Number(c.id),
                name: c.name,
                photoUrl: c.image_url || null,
                memberCount: Number(c.member_count) || 0,
                last: m ? (m.is_deleted ? '' : String(m.content || '').slice(0, 200)) : '',
                lastDeleted: !!(m && m.is_deleted),
                lastTime: m ? Number(m.created_at) : 0,
                lastIsMine: !!(m && m.sender_id === uid),
                lastSender: m ? (m.name || m.username) : '',
                unread: Number(unread.rows[0].n) || 0
            });
        }
        out.sort((a, b) => b.lastTime - a.lastTime);
        res.json(out);
    } catch (err) {
        console.error('api/community-conversations error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// The member has seen everything up to now (called when they open the chat).
app.post('/api/communities/:id/read', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const uid = req.session.userId;
        if (!(await isCommunityMember(req.params.id, uid))) return res.status(403).json({ error: "Siz bu jamoaga a'zo emassiz" });
        const max = await db.execute({ sql: 'SELECT COALESCE(MAX(id), 0) AS n FROM community_messages WHERE community_id = ?', args: [req.params.id] });
        await db.execute({
            sql: `INSERT INTO community_reads (community_id, user_id, last_read_id) VALUES (?, ?, ?)
                  ON CONFLICT(community_id, user_id) DO UPDATE SET last_read_id = MAX(community_reads.last_read_id, excluded.last_read_id)`,
            args: [req.params.id, uid, Number(max.rows[0].n)]
        });
        res.json({ success: true });
    } catch (err) {
        console.error('api/communities/:id/read error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// Read-only peek at the latest messages, so people can see what a community is like before joining.
app.get('/api/communities/:id/preview', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        if (COMMUNITY_PREVIEW_LIMIT <= 0) return res.json([]);
        const community = await getCommunityById(req.params.id);
        if (!community) return res.status(404).json({ error: 'Jamoa topilmadi' });
        const r = await db.execute({
            sql: `SELECT * FROM (
                      SELECT m.id, m.content, m.created_at, u.name, u.username, u.photo_url
                      FROM community_messages m JOIN users u ON u.id = m.sender_id
                      WHERE m.community_id = ? AND COALESCE(m.is_deleted, 0) = 0
                      ORDER BY m.created_at DESC, m.id DESC LIMIT ?
                  ) ORDER BY created_at ASC, id ASC`,
            args: [community.id, COMMUNITY_PREVIEW_LIMIT]
        });
        res.json(r.rows.map(m => ({
            id: m.id,
            senderName: m.name || m.username,
            senderPhoto: m.photo_url || null,
            content: String(m.content || '').slice(0, 300),
            createdAt: m.created_at
        })));
    } catch (err) {
        console.error('api/communities/:id/preview error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.delete('/api/communities/:id', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const community = await getCommunityById(req.params.id);
        if (!community) return res.status(404).json({ error: 'Jamoa topilmadi' });
        if (community.creator_id !== req.session.userId) {
            return res.status(403).json({ error: "Faqat jamoa yaratuvchisi uni o'chirishi mumkin" });
        }
        await deleteCommunityCascade(req.params.id);
        io.to(`community:${req.params.id}`).emit('community_deleted', { communityId: Number(req.params.id) });
        res.json({ success: true });
    } catch (err) {
        console.error('api/communities delete error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});



const onlineUsers = new Map(); // userId -> Set of socket ids

// Official Socket.IO v4 pattern: attach the same session middleware used by
// Express at the engine level so every socket gets req.session populated
// from the same cookie/store.
io.engine.use(sessionMiddleware);

io.on('connection', (socket) => {
    const session = socket.request.session;
    if (!session || !session.userId) {
        socket.disconnect(true);
        return;
    }
    const userId = session.userId;

    // A blocked account must not keep (or open) a live connection.
    getUserById(userId).then(u => { if (u && u.is_blocked) socket.disconnect(true); }).catch(() => {});
    // At most 30 chat messages per minute per person (stops flooding a chat or the database).
    const tooFast = () => rl.hit('socket-msg', String(userId), 30, 60 * 1000);

    if (!onlineUsers.has(userId)) onlineUsers.set(userId, new Set());
    onlineUsers.get(userId).add(socket.id);

    // This user's own username/name, looked up once per connection (the
    // client needs it to know which chat an incoming message belongs to).
    let myProfileCache = null;
    async function getMyProfile() {
        if (!myProfileCache) {
            const me = await getUserById(userId);
            myProfileCache = me ? { username: me.username, name: me.name } : { username: '', name: '' };
        }
        return myProfileCache;
    }
    const lastTypingSent = new Map(); // recipient username -> timestamp (rate limit)

    socket.on('send_message', async (data, callback) => {
        try {
            if (tooFast()) { if (callback) callback({ error: 'Juda tez yuboryapsiz. Biroz kuting.' }); return; }
            const { toUsername, content, replyToId } = data || {};
            const trimmed = (content || '').trim();
            if (!toUsername || !trimmed) {
                if (callback) callback({ error: 'Xabar bo‘sh bo‘lishi mumkin emas' });
                return;
            }
            if (trimmed.length > 4000) {
                if (callback) callback({ error: 'Xabar juda uzun (4000 belgigacha)' });
                return;
            }
            const receiver = await getUser(toUsername);
            if (!receiver) {
                if (callback) callback({ error: 'Foydalanuvchi topilmadi' });
                return;
            }

            // A reply is only valid if the quoted message belongs to this same conversation
            let validReplyId = null;
            let replyTo = null;
            if (replyToId) {
                const quoted = await db.execute({
                    sql: `SELECT id, content, sender_id, is_deleted FROM messages
                          WHERE id = ? AND ((sender_id = ? AND receiver_id = ?) OR (sender_id = ? AND receiver_id = ?))`,
                    args: [replyToId, userId, receiver.id, receiver.id, userId]
                });
                const q = quoted.rows[0];
                if (q) {
                    validReplyId = Number(q.id);
                    replyTo = {
                        id: validReplyId,
                        senderId: Number(q.sender_id),
                        content: q.is_deleted ? '' : q.content,
                        isDeleted: !!q.is_deleted
                    };
                }
            }

            const saved = await saveMessage(userId, receiver.id, trimmed, validReplyId);
            const myProfile = await getMyProfile();
            const payload = {
                id: saved.id,
                senderId: userId,
                senderUsername: myProfile.username,
                senderName: myProfile.name,
                receiverId: receiver.id,
                content: trimmed,
                createdAt: saved.createdAt,
                replyToId: validReplyId,
                replyTo
            };

            // Deliver to receiver if they're online right now
            const receiverSockets = onlineUsers.get(receiver.id);
            if (receiverSockets) {
                receiverSockets.forEach(sid => {
                    io.to(sid).emit('new_message', payload);
                });
            } else {
                // Not online in the app right now — notify via bell/push/Telegram instead.
                const sender = await getUserById(userId);
                const preview = trimmed.length > 80 ? trimmed.slice(0, 80).trim() + '…' : trimmed;
                notifyUser(receiver.id, {
                    type: 'message',
                    content: `💬 @${sender.username} sizga xabar yubordi: "${preview}"`,
                    link: `/messages?with=${sender.username}`,
                    pushTitle: 'Yangi xabar'
                });
            }

            if (callback) callback({ success: true, message: payload });
        } catch (err) {
            console.error('send_message error:', err);
            if (callback) callback({ error: 'Server xatosi' });
        }
    });

    // The other person opened the chat (or is looking at it) — mark their
    // messages read and tell the sender so their ticks turn into "read".
    socket.on('mark_read', async (data) => {
        try {
            const { withUsername } = data || {};
            if (!withUsername || typeof withUsername !== 'string') return;
            const other = await getUser(withUsername);
            if (!other) return;
            const changed = await markMessagesRead(other.id, userId);
            if (changed > 0) {
                const myProfile = await getMyProfile();
                const otherSockets = onlineUsers.get(Number(other.id));
                if (otherSockets) otherSockets.forEach(sid => io.to(sid).emit('messages_read', { byUsername: myProfile.username }));
            }
        } catch (err) {
            console.error('mark_read error:', err);
        }
    });

    // "is typing…" — relayed live, never stored. Rate-limited per recipient.
    socket.on('typing', async (data) => {
        try {
            const toUsername = data && data.toUsername;
            if (typeof toUsername !== 'string' || !toUsername) return;
            const now = Date.now();
            if (now - (lastTypingSent.get(toUsername) || 0) < 1500) return;
            if (lastTypingSent.size > 200) lastTypingSent.clear();
            lastTypingSent.set(toUsername, now);
            const receiver = await getUser(toUsername);
            if (!receiver) return;
            const receiverSockets = onlineUsers.get(Number(receiver.id));
            if (!receiverSockets) return;
            const myProfile = await getMyProfile();
            receiverSockets.forEach(sid => io.to(sid).emit('typing', { fromUsername: myProfile.username }));
        } catch (err) {
            console.error('typing error:', err);
        }
    });

    socket.on('delete_message', async (data, callback) => {
        try {
            const { messageId } = data || {};
            if (!messageId) { if (callback) callback({ error: 'ID kerak' }); return; }
            const deleted = await deleteMessage(messageId, userId);
            if (!deleted) { if (callback) callback({ error: "O'chirib bo'lmadi" }); return; }

            // Need the other party to notify them too — cheap enough to look up.
            const result = await db.execute({ sql: 'SELECT sender_id, receiver_id FROM messages WHERE id = ?', args: [messageId] });
            const row = result.rows[0];
            const payload = { id: Number(messageId) };
            if (row) {
                const otherId = Number(row.sender_id) === userId ? Number(row.receiver_id) : Number(row.sender_id);
                const otherSockets = onlineUsers.get(otherId);
                if (otherSockets) otherSockets.forEach(sid => io.to(sid).emit('message_deleted', payload));
            }
            const mySockets = onlineUsers.get(userId);
            if (mySockets) mySockets.forEach(sid => io.to(sid).emit('message_deleted', payload));

            if (callback) callback({ success: true });
        } catch (err) {
            console.error('delete_message error:', err);
            if (callback) callback({ error: 'Server xatosi' });
        }
    });

    // ---------- Community group chat (Socket.IO rooms) ----------
    socket.on('join_community', async (data, callback) => {
        try {
            const communityId = data && data.communityId;
            if (!communityId) return;
            const isMember = await isCommunityMember(communityId, userId);
            if (!isMember) {
                if (callback) callback({ error: "Siz bu jamoaga a'zo emassiz" });
                return;
            }
            socket.join(`community:${communityId}`);
            if (callback) callback({ success: true });
        } catch (err) {
            console.error('join_community error:', err);
            if (callback) callback({ error: 'Server xatosi' });
        }
    });

    socket.on('leave_community_room', (data) => {
        const communityId = data && data.communityId;
        if (communityId) socket.leave(`community:${communityId}`);
    });

    socket.on('send_community_message', async (data, callback) => {
        try {
            if (tooFast()) { if (callback) callback({ error: 'Juda tez yuboryapsiz. Biroz kuting.' }); return; }
            const { communityId, content, replyToId } = data || {};
            const trimmed = (content || '').trim();
            if (!communityId || !trimmed) {
                if (callback) callback({ error: 'Xabar bo‘sh bo‘lishi mumkin emas' });
                return;
            }
            const isMember = await isCommunityMember(communityId, userId);
            if (!isMember) {
                if (callback) callback({ error: "Siz bu jamoaga a'zo emassiz" });
                return;
            }

            let replyToPayload = null;
            if (replyToId) {
                const original = await getCommunityMessageById(replyToId);
                if (original && Number(original.community_id) === Number(communityId)) {
                    replyToPayload = {
                        id: original.id,
                        content: original.content,
                        senderUsername: original.username,
                        senderName: original.name
                    };
                }
            }

            const sender = await getUserById(userId);
            const saved = await saveCommunityMessage(communityId, userId, trimmed, replyToPayload ? replyToId : null);
            const payload = {
                id: saved.id,
                communityId: Number(communityId),
                senderId: userId,
                senderUsername: sender.username,
                senderName: sender.name,
                senderPhoto: sender.photo_url,
                content: trimmed,
                createdAt: saved.createdAt,
                replyTo: replyToPayload
            };

            // Broadcast to everyone currently in this community's room, including the sender
            io.to(`community:${communityId}`).emit('new_community_message', payload);

            // Also update the Messages inbox of every member who is online (preview + unread badge).
            try {
                const activity = {
                    communityId: Number(communityId), id: saved.id, senderId: userId,
                    senderName: sender.name, senderUsername: sender.username,
                    content: trimmed.slice(0, 200), createdAt: saved.createdAt
                };
                const members = await getCommunityMembers(communityId);
                for (const member of members) {
                    const sockets = onlineUsers.get(member.id);
                    if (sockets) for (const sid of sockets) io.to(sid).emit('community_activity', activity);
                }
            } catch (e) { console.error('community_activity error:', e); }

            if (callback) callback({ success: true, message: payload });
        } catch (err) {
            console.error('send_community_message error:', err);
            if (callback) callback({ error: 'Server xatosi' });
        }
    });

    socket.on('delete_community_message', async (data, callback) => {
        try {
            const { communityId, messageId } = data || {};
            if (!communityId || !messageId) { if (callback) callback({ error: 'Ma\'lumot yetarli emas' }); return; }

            const community = await getCommunityById(communityId);
            if (!community) { if (callback) callback({ error: 'Jamoa topilmadi' }); return; }
            const canModerate = await isCommunityAdminOrCreator(communityId, userId, community.creator_id);

            const deleted = await deleteCommunityMessage(messageId, userId, canModerate);
            if (!deleted) { if (callback) callback({ error: "O'chirib bo'lmadi" }); return; }

            io.to(`community:${communityId}`).emit('community_message_deleted', { id: Number(messageId), communityId: Number(communityId) });
            if (callback) callback({ success: true });
        } catch (err) {
            console.error('delete_community_message error:', err);
            if (callback) callback({ error: 'Server xatosi' });
        }
    });

    socket.on('disconnect', () => {
        const sockets = onlineUsers.get(userId);
        if (sockets) {
            sockets.delete(socket.id);
            if (sockets.size === 0) onlineUsers.delete(userId);
        }
    });
});

// ---------- 404 (must be the last route — catches anything unmatched above) ----------
app.use((req, res) => {
    res.status(404).sendFile(path.join(__dirname, '404.html'));
});

// ---------- Start server ----------
// The port only opens after the database is initialised. If Turso is unreachable, initDb() can wait forever and
// Render just sees silence until its 15-minute deploy timeout. So: log the phase, and fail fast with a clear message.
console.log('Initializing database...');
const DB_INIT_TIMEOUT_MS = 120000;
Promise.race([
    initDb(),
    new Promise((_, reject) => {
        const t = setTimeout(() => reject(new Error('initDb did not finish within ' + (DB_INIT_TIMEOUT_MS / 1000) + 's - Turso unreachable, paused or very slow')), DB_INIT_TIMEOUT_MS);
        if (t.unref) t.unref();
    })
])
    .then(() => {
        console.log('Database ready');
        httpServer.listen(PORT, () => {
            console.log(`Server running on http://localhost:${PORT}`);
            startMaintenanceJobs();
            registerTelegramWebhook();
        });
    })
    .catch(err => {
        console.error('Failed to initialize database:', err);
        process.exit(1);
    });
