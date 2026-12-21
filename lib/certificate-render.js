'use strict';
// Draws a person's name (and the verification ID) onto a certificate design.
//
// Uses @napi-rs/canvas, which draws text with real font files, so any font and any colour works and the
// result is crisp at every size. If that module is not installed (or fails), isAvailable() is false and
// server.js falls back to its older Jimp renderer, so certificates still get delivered.
//
// The editor page draws the preview with the browser's own <canvas> and the SAME font files and the SAME
// numbers (LAYOUT below, sent to the page by the API), so what the organizer sees is what gets printed.

const fs = require('fs');
const path = require('path');

let napi = null;
try { napi = require('@napi-rs/canvas'); } catch (e) { napi = null; }

const FONT_DIR = path.join(__dirname, '..', 'fonts');

// Keep this list short: a few good choices are easier to pick from than many.
const CERT_FONTS = [
    { key: 'classic', label: 'Oddiy',       file: 'OpenSans-Regular.ttf',            family: 'BMCert-classic' },
    { key: 'modern',  label: 'Zamonaviy',   file: 'Montserrat-SemiBold.ttf',         family: 'BMCert-modern' },
    { key: 'serif',   label: 'Klassik',     file: 'LibreBaskerville-Regular.ttf',    family: 'BMCert-serif' },
    { key: 'italic',  label: 'Nafis',       file: 'Lora-Italic.ttf',                 family: 'BMCert-italic' },
    { key: 'display', label: 'Dabdabali',   file: 'Gloock-Regular.ttf',              family: 'BMCert-display' },
    { key: 'script',  label: 'Qo‘lyozma',   file: 'NothingYouCouldDo-Regular.ttf',   family: 'BMCert-script' }
];
const DEFAULT_FONT = 'modern';
// Montserrat has Latin AND Cyrillic, so it catches any letter the chosen font does not have.
const FALLBACK_FAMILY = 'BMCert-modern';

const CERT_COLORS = [
    { hex: '#111111', label: 'Qora' },
    { hex: '#FFFFFF', label: 'Oq' },
    { hex: '#1A2B5F', label: "To'q ko'k" },
    { hex: '#2D1B69', label: 'Binafsha' },
    { hex: '#B8860B', label: 'Oltin' },
    { hex: '#8B1E2D', label: 'Bordo' },
    { hex: '#14532D', label: "To'q yashil" },
    { hex: '#4B5563', label: 'Kulrang' }
];
const DEFAULT_COLOR = '#111111';

// The numbers the browser preview must use too (sent to the editor by the API).
const LAYOUT = {
    lineHeightFactor: 1.2,   // font size in px = (size% of image height) / 1.2
    maxWidthFraction: 0.9,   // a name wider than 90% of the image is shrunk to fit
    minSizePct: 2,
    maxSizePct: 20,
    defaultSizePct: 6.5,
    stampFontDivisor: 105,   // ID stamp text size in px = image width / 105 (at least 14)
    stampBottomFraction: 0.03
};

let fontsRegistered = false;
function registerFonts() {
    if (!napi || fontsRegistered) return;
    for (const f of CERT_FONTS) {
        try { napi.GlobalFonts.registerFromPath(path.join(FONT_DIR, f.file), f.family); }
        catch (e) { console.error('Could not load certificate font', f.file, e.message); }
    }
    fontsRegistered = true;
}

function isAvailable() { return !!napi; }

function fontByKey(key) {
    return CERT_FONTS.find(f => f.key === key) || CERT_FONTS.find(f => f.key === DEFAULT_FONT);
}
function isValidFontKey(key) { return CERT_FONTS.some(f => f.key === key); }

// Accepts '#abc', '#aabbcc', and the old words 'black' / 'white'. Returns '#rrggbb', or null if not a colour.
function normalizeColor(value) {
    if (value == null || value === '') return null;
    const v = String(value).trim().toLowerCase();
    if (v === 'black') return '#000000';
    if (v === 'white') return '#ffffff';
    let m = v.match(/^#([0-9a-f]{3})$/);
    if (m) return '#' + m[1].split('').map(c => c + c).join('');
    m = v.match(/^#([0-9a-f]{6})$/);
    return m ? '#' + m[1] : null;
}
function isLightColor(hex) {
    const h = normalizeColor(hex) || DEFAULT_COLOR;
    const r = parseInt(h.slice(1, 3), 16), g = parseInt(h.slice(3, 5), 16), b = parseInt(h.slice(5, 7), 16);
    return (0.299 * r + 0.587 * g + 0.114 * b) > 140;
}

// Most fonts lack the Uzbek apostrophes (ʻ ʼ), and a straight ' looks crude in display fonts.
// Map every apostrophe variant to a proper typographic one that all of our fonts have.
function normalizeName(text) {
    return String(text == null ? '' : text)
        .replace(/[\u02bb\u2018]/g, '\u2018')       // ʻ ‘  -> ‘   (O‘zbek, G‘ayrat)
        .replace(/['`\u00b4\u02bc\u2019]/g, '\u2019') // ' ` ´ ʼ ’ -> ’
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 80);
}

function fontCss(fontKey, px) {
    const f = fontByKey(fontKey);
    return `${px}px "${f.family}", "${FALLBACK_FAMILY}", sans-serif`;
}

// Where the name goes and how big it is, for an image of W x H pixels. Pure arithmetic + one measurement,
// shared by the real renderer (and mirrored by the editor page).
function layoutName(ctx, text, fontKey, W, H, sizePct) {
    let px = (H * sizePct / 100) / LAYOUT.lineHeightFactor;
    ctx.font = fontCss(fontKey, px);
    let width = ctx.measureText(text).width;
    const maxW = W * LAYOUT.maxWidthFraction;
    if (width > maxW && width > 0) {
        px = px * (maxW / width);
        ctx.font = fontCss(fontKey, px);
        width = ctx.measureText(text).width;
    }
    const m = ctx.measureText(text);
    const asc = Number.isFinite(m.fontBoundingBoxAscent) ? m.fontBoundingBoxAscent : px * 0.8;
    const desc = Number.isFinite(m.fontBoundingBoxDescent) ? m.fontBoundingBoxDescent : px * 0.2;
    return { px, width, baselineShift: (asc - desc) / 2 };
}

function drawStamp(ctx, W, H, code) {
    const px = Math.max(14, Math.round(W / LAYOUT.stampFontDivisor));
    ctx.font = `${px}px "BMCert-classic", "${FALLBACK_FAMILY}", sans-serif`;
    const label = `ID: ${code}  |  birmillat.uz/sertifikat`;
    const tw = ctx.measureText(label).width;
    const m = ctx.measureText(label);
    const asc = Number.isFinite(m.fontBoundingBoxAscent) ? m.fontBoundingBoxAscent : px * 0.8;
    const desc = Number.isFinite(m.fontBoundingBoxDescent) ? m.fontBoundingBoxDescent : px * 0.2;
    const padX = Math.round(px * 0.9), padY = Math.round(px * 0.45);
    const pw = Math.round(tw + padX * 2), ph = Math.round(asc + desc + padY * 2);
    const x = Math.max(0, Math.round((W - pw) / 2));
    const y = Math.max(0, Math.round(H - ph - H * LAYOUT.stampBottomFraction));
    // A translucent white pill so the ID stays readable on any design colour.
    ctx.fillStyle = 'rgba(255,255,255,0.88)';
    const r = Math.round(ph / 4);
    ctx.beginPath();
    ctx.moveTo(x + r, y); ctx.lineTo(x + pw - r, y); ctx.quadraticCurveTo(x + pw, y, x + pw, y + r);
    ctx.lineTo(x + pw, y + ph - r); ctx.quadraticCurveTo(x + pw, y + ph, x + pw - r, y + ph);
    ctx.lineTo(x + r, y + ph); ctx.quadraticCurveTo(x, y + ph, x, y + ph - r);
    ctx.lineTo(x, y + r); ctx.quadraticCurveTo(x, y, x + r, y);
    ctx.closePath(); ctx.fill();
    ctx.fillStyle = '#111111';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'alphabetic';
    ctx.fillText(label, x + pw / 2, y + ph / 2 + (asc - desc) / 2);
}

// options: { templateBuffer, name, xPct, yPct, sizePct, color, font, code, maxSide, pngLimitBytes }
// Returns { buffer, mime, width, height }.
async function renderCertificate(options) {
    if (!napi) throw new Error('@napi-rs/canvas is not installed');
    registerFonts();
    const o = options || {};
    const img = await napi.loadImage(o.templateBuffer);
    const srcW = img.width, srcH = img.height;
    if (!srcW || !srcH) throw new Error('Template image has no size');

    // Never build a canvas bigger than maxSide on its long edge (memory on a small server).
    const maxSide = o.maxSide || 4200;
    const scale = Math.min(1, maxSide / Math.max(srcW, srcH));
    const W = Math.max(1, Math.round(srcW * scale)), H = Math.max(1, Math.round(srcH * scale));

    const canvas = napi.createCanvas(W, H);
    const ctx = canvas.getContext('2d');
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(img, 0, 0, W, H);

    const text = normalizeName(o.name);
    if (text) {
        const sizePct = Math.min(LAYOUT.maxSizePct, Math.max(LAYOUT.minSizePct, Number(o.sizePct) || LAYOUT.defaultSizePct));
        const lay = layoutName(ctx, text, o.font, W, H, sizePct);
        ctx.fillStyle = normalizeColor(o.color) || DEFAULT_COLOR;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'alphabetic';
        const x = W * (Number(o.xPct) / 100);
        const y = H * (Number(o.yPct) / 100);
        ctx.fillText(text, x, y + lay.baselineShift);
    }
    if (o.code) drawStamp(ctx, W, H, o.code);

    if (o.jpeg) {
        return { buffer: await canvas.encode('jpeg', o.jpegQuality || 90), mime: 'image/jpeg', width: W, height: H };
    }
    let buffer = await canvas.encode('png');
    // A huge PNG (photo-like designs) can exceed what mail servers accept: send a high-quality JPEG instead.
    const limit = o.pngLimitBytes || 8 * 1024 * 1024;
    if (buffer.length > limit) {
        return { buffer: await canvas.encode('jpeg', 93), mime: 'image/jpeg', width: W, height: H };
    }
    return { buffer, mime: 'image/png', width: W, height: H };
}

// Reads a template's size (and downsizes an oversized upload) without needing Jimp.
// Returns { width, height, buffer, mime } - buffer is the original unless it had to be shrunk.
async function inspectTemplate(buffer, { maxSide = 4200 } = {}) {
    if (!napi) throw new Error('@napi-rs/canvas is not installed');
    const img = await napi.loadImage(buffer);
    const w = img.width, h = img.height;
    if (!w || !h) throw new Error('Unreadable image');
    if (Math.max(w, h) <= maxSide) return { width: w, height: h, buffer, resized: false };
    const s = maxSide / Math.max(w, h);
    const nw = Math.round(w * s), nh = Math.round(h * s);
    const c = napi.createCanvas(nw, nh);
    const cx = c.getContext('2d');
    cx.imageSmoothingQuality = 'high';
    cx.drawImage(img, 0, 0, nw, nh);
    const isJpeg = buffer[0] === 0xFF && buffer[1] === 0xD8;
    const out = isJpeg ? await c.encode('jpeg', 95) : await c.encode('png');
    return { width: nw, height: nh, buffer: out, resized: true, mime: isJpeg ? 'image/jpeg' : 'image/png' };
}

module.exports = {
    isAvailable, registerFonts, renderCertificate, inspectTemplate,
    CERT_FONTS, CERT_COLORS, DEFAULT_FONT, DEFAULT_COLOR, LAYOUT,
    fontByKey, isValidFontKey, normalizeColor, isLightColor, normalizeName
};
