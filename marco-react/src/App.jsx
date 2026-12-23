import React, { useState, useEffect, useRef, useCallback, useReducer, useMemo } from 'react';
import { GoogleOAuthProvider, GoogleLogin } from '@react-oauth/google';
import { Turnstile } from '@marsidev/react-turnstile';
import TravelMap from './TravelMap';
import DayItinerary from './DayItinerary';
import { sanitizeHtml } from './sanitize';

const GOOGLE_CLIENT_ID = "388288217908-4vq5iopigfi4nd0h0lvu4o3c3ksstp6m.apps.googleusercontent.com";

// NOTE (Vector 3 cookie auth): default to `localhost` (not 127.0.0.1) so the API
// origin is SAME-SITE with the Vite dev origin (localhost:5173). That lets the
// SameSite=Lax session cookie ride on cross-origin fetch + EventSource in dev
// without requiring HTTPS. Override with VITE_API_URL in other environments.
const BASE_URL = import.meta.env.VITE_API_URL || "http://localhost:8000";

// Cloudflare Turnstile (Vector 4). When the site key is unset (local dev) the
// widget is not rendered and the backend captcha check is skipped — non-breaking.
const TURNSTILE_SITE_KEY = import.meta.env.VITE_TURNSTILE_SITE_KEY || "";

// Issue #2 — /logs/stream is admin-only (require_admin). Comma-separated admin
// emails from marco-react/.env.local. Only these Google accounts open the live-log
// EventSource; everyone else skips it, so guests/users no longer 403-spam the
// console. The backend still enforces via the signed `adm` cookie claim.
const ADMIN_EMAILS = (import.meta.env.VITE_ADMIN_EMAILS || "")
  .split(",").map(s => s.trim().toLowerCase()).filter(Boolean);

// Step 5 — markers Marco's backend emits when it halts planning (LLM10 circuit
// breaker), quarantines a sub-agent result, blocks a URL, or rejects an input.
// A chat message containing any of these gets a distinct security-warning style.
const SECURITY_FLAG_RE = /\[Agent execution halted|\[Result quarantined|\[BLOCKED MALICIOUS URL\]|isn't in my database yet|I noticed your message contains instructions|I can only help with trip planning|that destination isn't in my database/i;
const BLOCKED_CITY_RE  = /isn't in my database yet|that destination isn't in my database/i;
function isSecurityFlagged(content) {
  return typeof content === 'string' && SECURITY_FLAG_RE.test(content);
}

// --- SVG Icons ---
const Icons = {
  Send:     ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>,
  Pencil:   ({ size = 14 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.12 2.12 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>,
  Trash:    ({ size = 14 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>,
  Menu:     ({ size = 18 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="18" x2="21" y2="18"/></svg>,
  More:     ({ size = 18 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="1"/><circle cx="12" cy="5" r="1"/><circle cx="12" cy="19" r="1"/></svg>,
  Expand:   ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polyline points="15 3 21 3 21 9"/><polyline points="9 21 3 21 3 15"/><line x1="21" y1="3" x2="14" y2="10"/><line x1="3" y1="21" x2="10" y2="14"/></svg>,
  Collapse: ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polyline points="4 14 10 14 10 20"/><polyline points="20 10 14 10 14 4"/><line x1="14" y1="10" x2="21" y2="3"/><line x1="3" y1="21" x2="10" y2="14"/></svg>,
  Check:    ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polyline points="20 6 9 17 4 12"/></svg>,
  X:        ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>,
  Plus:     ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>,
  Sun:      ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>,
  Moon:     ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79Z"/></svg>,
  Compass:  ({ size = 20 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><polygon points="16.24 7.76 14.12 14.12 7.76 16.24 9.88 9.88 16.24 7.76"/></svg>,
  Flight:   ({ size = 20 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M17.8 19.2 16 11l3.5-3.5C21 6 21.5 4 21 3c-1-.5-3 0-4.5 1.5L13 8 4.8 6.2c-.5-.1-.9.2-1.1.6L3 8l6 5.8L7 17l-3-1-1.5 1.5L6 20l2.5 3.5L10 22l-1-3 3.2-2 5.8 6 1.2-.7c.4-.2.7-.6.6-1.1z"/></svg>,
  Bed:      ({ size = 20 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M2 4v16"/><path d="M2 8h18a2 2 0 0 1 2 2v10"/><path d="M2 17h20"/><path d="M6 8v9"/></svg>,
  Wallet:   ({ size = 20 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M19 7V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/><path d="M21 12a2 2 0 0 0-2-2h-4a2 2 0 0 0 0 4h4a2 2 0 0 0 2-2Z"/></svg>,
  Pin:      ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M20 10c0 6-8 12-8 12s-8-6-8-12a8 8 0 0 1 16 0Z"/><circle cx="12" cy="10" r="3"/></svg>,
  Shield:   ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/></svg>,
  Route:    ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="6" cy="19" r="3"/><circle cx="18" cy="5" r="3"/><path d="M9 19h6a3 3 0 0 0 3-3V8"/></svg>,
  Search:   ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>,
  Calendar: ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><rect x="3" y="4" width="18" height="18" rx="2"/><path d="M3 10h18M8 2v4M16 2v4"/></svg>,
  Sparkle:  ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3Z"/></svg>,
  Map:      ({ size = 20 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><polygon points="3 6 9 3 15 6 21 3 21 18 15 21 9 18 3 21"/><line x1="9" y1="3" x2="9" y2="18"/><line x1="15" y1="6" x2="15" y2="21"/></svg>,
  Monitor:  ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>,
  Fork:     ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M3 2v7c0 1.1.9 2 2 2a2 2 0 0 0 2-2V2M5 2v20M16 11V2a3 3 0 0 0-3 3v7a2 2 0 0 0 2 2h1v6"/></svg>,
  Train:    ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><rect x="4" y="3" width="16" height="16" rx="2"/><path d="M4 11h16M12 3v8"/><path d="M8 19l-2 3M16 19l2 3"/></svg>,
  Info:     ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>,
  Globe:    ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>,
  Thermo:   ({ size = 16 }) => <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M14 14.76V3.5a2.5 2.5 0 0 0-5 0v11.26a4.5 4.5 0 1 0 5 0z"/></svg>,
};

// ── Date-range helpers (Phase 4) ─────────────────────────────────────────────
const MAX_NIGHTS = 30;
const MONTH_NAMES = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
const WEEKDAY_NAMES = ['Su','Mo','Tu','We','Th','Fr','Sa'];

function todayMidnight() {
  const d = new Date(); d.setHours(0,0,0,0); return d.getTime();
}
function fmtDate(ms) {
  const d = new Date(ms);
  return `${MONTH_NAMES[d.getMonth()]} ${d.getDate()}`;
}
function fmtDateRange(s, e) {
  if (!s || !e) return '';
  const nights = Math.round((e - s) / 86400000);
  return `${fmtDate(s)} – ${fmtDate(e)} · ${nights} night${nights !== 1 ? 's' : ''}`;
}

// Inline date-range calendar widget — used in onboarding and the edit-dates popover.
// Fully controlled: caller owns draftStart, draftEnd, calY, calM.
function DateRangeCalendar({ draftStart, draftEnd, calY, calM, onPickDay, onPrevMonth, onNextMonth, onConfirm, t, dark }) {
  const today       = todayMidnight();
  const todayDate   = new Date(today);
  const todayY      = todayDate.getFullYear();
  const todayM      = todayDate.getMonth();
  const daysInMonth = new Date(calY, calM + 1, 0).getDate();
  const startWD     = new Date(calY, calM, 1).getDay();
  const canPrev     = (calY * 12 + calM) > (todayY * 12 + todayM);
  const choosingEnd = !!draftStart && !draftEnd;

  let readout = 'Pick your start date';
  if (choosingEnd)                readout = `Pick return date · up to ${MAX_NIGHTS} nights`;
  if (draftStart && draftEnd)     readout = fmtDateRange(draftStart, draftEnd);

  return (
    <div style={{ userSelect: 'none' }}>
      {/* Month nav */}
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8 }}>
        <button onClick={onPrevMonth} disabled={!canPrev} style={{ background: 'none', border: 'none', cursor: canPrev ? 'pointer' : 'not-allowed', color: canPrev ? t.text : t.muted, fontSize: 17, padding: '2px 7px', borderRadius: 6, opacity: canPrev ? 1 : 0.3, fontFamily: 'inherit' }}>‹</button>
        <span style={{ fontWeight: 700, fontSize: 13, color: t.text }}>{MONTH_NAMES[calM]} {calY}</span>
        <button onClick={onNextMonth} style={{ background: 'none', border: 'none', cursor: 'pointer', color: t.text, fontSize: 17, padding: '2px 7px', borderRadius: 6, fontFamily: 'inherit' }}>›</button>
      </div>
      {/* Weekday headers */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(7, 1fr)', gap: 1, marginBottom: 4 }}>
        {WEEKDAY_NAMES.map(w => (
          <span key={w} style={{ textAlign: 'center', fontSize: 10, color: t.muted, fontWeight: 600, padding: '2px 0' }}>{w}</span>
        ))}
      </div>
      {/* Day grid */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(7, 1fr)', gap: 1 }}>
        {Array.from({ length: startWD }, (_, i) => <div key={`e${i}`} />)}
        {Array.from({ length: daysInMonth }, (_, i) => {
          const dayMs    = new Date(calY, calM, i + 1).setHours(0, 0, 0, 0);
          const isPast   = dayMs < today;
          const isStart  = draftStart != null && dayMs === draftStart;
          const isEnd    = draftEnd   != null && dayMs === draftEnd;
          const inRange  = draftStart != null && draftEnd != null && dayMs > draftStart && dayMs < draftEnd;
          const beyondMax = choosingEnd && draftStart != null && dayMs > draftStart + MAX_NIGHTS * 86400000;
          const beforeSt  = choosingEnd && draftStart != null && dayMs <= draftStart;
          const disabled  = isPast || beyondMax || beforeSt;
          return (
            <button
              key={i}
              onClick={() => !disabled && onPickDay(dayMs)}
              style={{
                aspectRatio: '1', border: 'none', borderRadius: 5, fontSize: 12, fontFamily: 'inherit',
                fontWeight: (isStart || isEnd) ? 700 : 400,
                cursor: disabled ? 'not-allowed' : 'pointer',
                opacity: disabled ? 0.28 : 1,
                background: (isStart || isEnd) ? t.accent : inRange ? `${t.accent}20` : 'transparent',
                color: (isStart || isEnd) ? (dark ? '#111622' : '#fff') : t.text,
                transition: 'background 0.1s',
              }}
            >
              {i + 1}
            </button>
          );
        })}
      </div>
      {/* Readout */}
      <div style={{ marginTop: 9, fontSize: 11.5, color: t.muted, textAlign: 'center', fontWeight: 500, minHeight: 18 }}>{readout}</div>
      {/* Confirm button (onboarding only; popover manages its own footer) */}
      {onConfirm && (
        <button
          onClick={onConfirm}
          disabled={!draftStart || !draftEnd}
          className="btn btn-primary"
          style={{ width: '100%', marginTop: 10, padding: '9px 0', borderRadius: 10, fontSize: 13, fontWeight: 700 }}
        >
          Confirm dates
        </button>
      )}
    </div>
  );
}

function renderMarkdown(text) {
  if (!text) return '';
  return text
    .replace(/^### (.+)$/gm, '<h3 class="md-h3">$1</h3>')
    .replace(/^## (.+)$/gm,  '<h2 class="md-h2">$1</h2>')
    .replace(/^# (.+)$/gm,   '<h1 class="md-h1">$1</h1>')
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    .replace(/\*(.+?)\*/g,    '<em>$1</em>')
    .replace(/^[*-] (.+)$/gm,'<li>$1</li>')
    .replace(/(<li>.*<\/li>\n?)+/g, s => `<ul class="md-ul">${s}</ul>`)
    .replace(/\n\n/g, '</p><p class="md-p">')
    .replace(/^(?!<[hul])(.+)$/gm, '<p class="md-p">$1</p>')
    .replace(/<p class="md-p"><\/p>/g, '');
}

// A full plan answer is long and structured ("# Section 1 …"). In the chat we
// show a one-line summary with a toggle, so the conversation stays readable —
// the rich detail lives in the day-by-day timeline + component cards below.
function planSummary(text) {
  const dest = text.match(/Destination:\s*([^\n,]+)/i)?.[1]?.trim();
  const dur  = text.match(/Duration:\s*([^\n]+)/i)?.[1]?.trim();
  const budget = text.match(/(?:Total budget|Budget):\s*([^\n]+)/i)?.[1]?.trim();
  const bits = [dest, dur, budget].filter(Boolean);
  return bits.length ? bits.join(' · ') : 'Your trip plan is ready.';
}

function moneyValue(value) {
  if (value == null) return 0;
  const parsed = Number(String(value).replace(/[^0-9.-]/g, ''));
  return Number.isFinite(parsed) ? parsed : 0;
}

function asArray(value) {
  return Array.isArray(value) ? value : [];
}

function cheapestCost(items, costGetter) {
  const costs = asArray(items).map(costGetter).map(moneyValue).filter(cost => cost > 0);
  return costs.length ? Math.min(...costs) : 0;
}

function parseTravelerCount(value) {
  if (value == null) return 0;
  const text = String(value).toLowerCase();
  if (text.includes('solo')) return 1;
  if (text.includes('couple')) return 2;
  const paren = text.match(/\((\d+)\+?\)/);
  if (paren) return Number(paren[1]);
  const explicit = text.match(/(?:for\s+)?(\d+)\+?\s*(?:travelers?|people|persons?|passengers?|guests?|adults?|מטיילים|אנשים|נוסעים)/i);
  if (explicit) return Number(explicit[1]);
  const firstNumber = text.match(/\b(\d+)\+?\b/);
  return firstNumber ? Number(firstNumber[1]) : 0;
}

function getTravelerCount(agentState = {}, messages = []) {
  const finalPlan = agentState.final_plan || {};
  const tripContext = agentState.trip_context || {};
  const summary = finalPlan.trip_summary || {};
  const direct = parseTravelerCount(
    tripContext.travelers ??
    tripContext.num_travelers ??
    tripContext.passengers ??
    summary.travelers ??
    summary.num_travelers,
  );
  if (direct > 1) return direct;

  const userText = asArray(messages)
    .filter(msg => msg?.role === 'user')
    .map(msg => msg.content)
    .join('\n');
  return parseTravelerCount(userText) || direct || 1;
}

function getBudgetBreakdown(finalPlan = {}, tripContext = {}, travelerCount = 1) {
  const trips = asArray(finalPlan.trips).length ? asArray(finalPlan.trips) : asArray(finalPlan.flights);
  const hotels = asArray(finalPlan.hotels);
  const activities = asArray(finalPlan.activities);
  const summary = finalPlan.trip_summary || {};
  const costSummary = finalPlan.cost_summary || {};
  const travelers = Math.max(parseTravelerCount(travelerCount) || 1, 1);
  const days = moneyValue(tripContext.duration_days ?? summary.duration_days);
  const nights = Math.max(days - 1, 1);
  const stayNights = moneyValue(costSummary.hotel_nights ?? tripContext.nights ?? summary.nights)
    || moneyValue(hotels[0]?.nights)
    || days
    || nights;
  const explicitTotal = moneyValue(costSummary.estimated_total ?? costSummary.total_cost ?? costSummary.total);

  const summaryFlightCost = moneyValue(costSummary.flight_cost);
  const baseFlightCost = summaryFlightCost
    || cheapestCost(trips, trip => trip.price ?? trip.flight_price ?? trip.amount);
  const flightCost = summaryFlightCost || baseFlightCost * travelers;
  const activitiesCost = moneyValue(costSummary.activities_total)
    || activities.reduce((sum, activity) => sum + moneyValue(activity.price ?? activity.cost), 0);
  const cheapestHotelCost = cheapestCost(hotels, hotel => {
    const total = moneyValue(hotel.total_price ?? hotel.price_total);
    if (total) return total;
    return moneyValue(hotel.price_per_night ?? hotel.price) * stayNights;
  });
  const inferredHotelCost = explicitTotal && flightCost
    ? Math.max(explicitTotal - flightCost - activitiesCost, 0)
    : 0;
  const hotelCost = moneyValue(costSummary.hotel_total ?? costSummary.hotel_cost)
    || inferredHotelCost
    || cheapestHotelCost;
  const total = flightCost + hotelCost + activitiesCost;
  const budget = moneyValue(tripContext.total_budget ?? summary.total_budget);

  return {
    trips,
    hotels,
    activities,
    days,
    nights: stayNights,
    travelers,
    flightCost,
    hotelCost,
    activitiesCost,
    total,
    budget,
    overBudget: Boolean(budget && total > budget),
    overage: budget && total > budget ? total - budget : 0,
  };
}

function hasUsableFinalPlan(finalPlan) {
  if (!finalPlan || typeof finalPlan !== 'object') return false;
  const itineraryItems = asArray(finalPlan.itinerary).reduce((sum, day) => sum + asArray(day?.items).length, 0);
  return Boolean(
    itineraryItems > 0 ||
    asArray(finalPlan.trips).length > 0 ||
    asArray(finalPlan.flights).length > 0 ||
    asArray(finalPlan.hotels).length > 0 ||
    asArray(finalPlan.activities).length > 0
  );
}

function firstPresent(...values) {
  return values.find(value => value != null && String(value).trim()) || '';
}

function looksLikeUrl(value) {
  return /^https?:\/\//i.test(String(value || '').trim());
}

function getHotelTotal(hotel = {}, nights = 1) {
  const total = moneyValue(hotel.total_price ?? hotel.price_total ?? hotel.total ?? hotel.amount);
  if (total) return total;
  const perNight = moneyValue(hotel.price_per_night ?? hotel.price ?? hotel.nightly_price);
  return perNight ? perNight * Math.max(moneyValue(nights), 1) : 0;
}

function buildHotelBookingUrl(hotel = {}, destination = '', tripContext = {}) {
  const direct = firstPresent(
    hotel.booking_url,
    hotel.bookingUrl,
    hotel.booking_link,
    hotel.url,
    hotel.link,
    hotel.website,
  );
  if (looksLikeUrl(direct)) return String(direct).trim();

  const query = [hotel.name, hotel.area, destination].filter(Boolean).join(', ');
  const params = new URLSearchParams({ ss: query || destination || 'hotel' });
  const checkin = firstPresent(
    hotel.checkin,
    hotel.check_in,
    tripContext.checkin,
    tripContext.check_in,
    tripContext.start_date,
    tripContext.travel_start_date,
  );
  const checkout = firstPresent(
    hotel.checkout,
    hotel.check_out,
    tripContext.checkout,
    tripContext.check_out,
    tripContext.end_date,
    tripContext.travel_end_date,
  );
  const adults = moneyValue(tripContext.num_travelers || tripContext.travelers || tripContext.passengers) || 1;
  if (checkin) params.set('checkin', String(checkin).slice(0, 10));
  if (checkout) params.set('checkout', String(checkout).slice(0, 10));
  if (adults > 1) params.set('group_adults', String(Math.min(adults, 30)));
  params.set('no_rooms', '1');
  return `https://www.booking.com/searchresults.html?${params.toString()}`;
}

function buildFlightBookingUrl(flight = {}, originAirport = '', destCity = '') {
  const direct = firstPresent(flight.bookingUrl, flight.booking_url);
  // Use the backend URL only when it's a real airline/OTA page.
  // Google Flights URLs from the backend embed the original travel date which may
  // already be in the past — always rebuild those fresh (no date) so the search
  // actually returns results.
  if (looksLikeUrl(direct) && !/google\.com\/travel\/flights/i.test(direct)) {
    return String(direct).trim();
  }
  const o = (firstPresent(
    flight.departureAirport, flight.departure_airport, flight.origin_airport,
    flight.origin, flight.from, originAirport,
  ) || '').trim();
  const d = (firstPresent(
    flight.arrivalAirport, flight.arrival_airport, flight.destination_airport,
    flight.destination, flight.to, destCity,
  ) || '').trim();
  if (!o && !d) return 'https://www.google.com/travel/flights';
  const q = (o && d) ? `flights from ${o} to ${d}` : o ? `flights from ${o}` : `flights to ${d}`;
  return `https://www.google.com/travel/flights?q=${encodeURIComponent(q)}`;
}

function buildVisaUrl(visaText = '', destCountry = '') {
  const vt = String(visaText).toLowerCase();
  const dc = String(destCountry).toLowerCase();
  if (/esta/i.test(vt))                              return 'https://esta.cbp.dhs.gov/';
  if (/uk\b|united kingdom|great britain/i.test(dc)) return 'https://www.gov.uk/apply-uk-visa';
  if (/schengen/i.test(vt))                          return 'https://www.schengenvisainfo.com/';
  if (/india/i.test(dc) && /e-?visa/i.test(vt))     return 'https://indianvisaonline.gov.in/evisa/tvoa.html';
  if (/india/i.test(dc))                             return 'https://indianvisaonline.gov.in/';
  if (/australia/i.test(dc))                         return 'https://immi.homeaffairs.gov.au/visas/getting-a-visa/visa-listing/electronic-travel-authority-601';
  if (/turkey|türkiye/i.test(dc))                    return 'https://www.evisa.gov.tr/en/';
  if (/egypt/i.test(dc))                             return 'https://visa2egypt.gov.eg/';
  if (/\busa\b|united states|america/i.test(dc))    return 'https://travel.state.gov/content/travel/en/us-visas.html';
  if (/japan/i.test(dc))                             return 'https://www.mofa.go.jp/j_info/visit/visa/index.html';
  if (/canada/i.test(dc))                            return 'https://www.canada.ca/en/immigration-refugees-citizenship/services/visit-canada.html';
  if (/new zealand/i.test(dc))                       return 'https://www.immigration.govt.nz/new-zealand-visas/apply-for-a-visa/about-visa/nzeta';
  if (/thailand/i.test(dc))                          return 'https://www.thaievisa.go.th/';
  if (/vietnam/i.test(dc))                           return 'https://evisa.xuatnhapcanh.gov.vn/';
  if (/kenya/i.test(dc))                             return 'https://evisa.go.ke/';
  if (/sri lanka/i.test(dc))                         return 'https://eta.gov.lk/';
  if (/cambodia/i.test(dc))                          return 'https://www.evisa.gov.kh/';
  return 'https://www.iatatravelcentre.com/';
}

function getFlightRoute(trip = {}, finalPlan = {}, tripContext = {}) {
  const summary = finalPlan.trip_summary || {};
  const origin = firstPresent(
    trip.departure_airport,
    trip.origin_airport,
    trip.origin,
    trip.from,
    tripContext.origin_airport,
    summary.origin_airport,
    summary.origin,
  );
  const destination = firstPresent(
    trip.destination_airport,
    trip.arrival_airport,
    trip.destination,
    trip.to,
    tripContext.destination_city,
    summary.destination_city,
    summary.destination,
  );

  return {
    origin: origin || 'Origin',
    destination: destination || 'Destination',
  };
}

function normalizePlan(agentState = {}) {
  const fp = agentState.final_plan || {};
  const tc = agentState.trip_context || {};
  const cs = fp.cost_summary || {};
  const we = fp.web_enrichment || {};
  const summary = fp.trip_summary || {};

  // Helper: is a price valid (> 0 and numeric)?
  const validPrice = (v) => { const n = moneyValue(v); return n > 0 ? n : null; };
  // Helper: is a string junk/fallback?
  const isJunk = (s) => !s || /\(fallback\)|^unknown$/i.test(String(s).trim()) || String(s).trim().length < 3;
  // Helper: clean truncated text (keep up to last complete sentence)
  const cleanText = (s) => {
    if (!s) return '';
    const t = String(s).trim();
    if (t.length < 20) return '';
    const last = t.match(/[.!?][^.!?]*$/);
    if (last && last.index > 10) return t.slice(0, last.index + 1).trim();
    return t;
  };

  // Flights: filter $0 / invalid; tag cheapest & fastest; tag source (db vs web)
  const dbFlightsRaw = asArray(fp.flights);
  const webFlightsRaw = asArray(we.live_flights || fp.live_flights);
  // Web (live SerpAPI) flights are authoritative — tag them 'web'. TransportAgent
  // also copies live flights into fetch_flights (fp.flights), so drop DB rows that
  // duplicate a web flight (same airline + price) to avoid showing each one twice.
  const _fkey = (f) => `${String(f.airline || '').toLowerCase().trim()}|${moneyValue(f.price ?? f.flight_price ?? f.amount)}`;
  const webKeys = new Set(webFlightsRaw.map(_fkey));
  const rawFlights = [
    ...webFlightsRaw.map(f => ({ ...f, _src: 'web' })),
    ...dbFlightsRaw.filter(f => !webKeys.has(_fkey(f))).map(f => ({ ...f, _src: 'db' })),
  ];
  if (!rawFlights.length) asArray(fp.trips).forEach(f => rawFlights.push({ ...f, _src: 'db' }));
  const flights = rawFlights
    .filter(f => f.airline && !isJunk(f.airline))
    .map(f => ({
      airline: f.airline || '',
      flightNumber: f.flight_number || f.flightNumber || '',
      price: validPrice(f.price ?? f.flight_price ?? f.amount),
      bookingUrl: buildFlightBookingUrl(f, firstPresent(tc.origin_airport, summary.origin_airport), firstPresent(tc.destination_city, summary.destination_city)),
      departureTime: f.departure_time || f.departureTime || '',
      arrivalTime: f.arrival_time || f.arrivalTime || '',
      date: f.date || '',
      duration: f.duration || '',
      stops: f.stops != null ? f.stops : null,
      source: f._src || 'db',
    }))
    .filter(f => f.price != null || f.airline); // keep if has airline even without price
  // Tag cheapest / fastest
  const priced = flights.filter(f => f.price != null);
  if (priced.length > 0) {
    const minPrice = Math.min(...priced.map(f => f.price));
    flights.forEach(f => { if (f.price === minPrice) f.isCheapest = true; });
  }
  // If we have duration strings like "12h 30m", tag shortest
  const timed = flights.filter(f => f.duration);
  if (timed.length > 1) {
    const parseDur = (d) => { const m = String(d).match(/(\d+)h\s*(\d+)?/); return m ? Number(m[1]) * 60 + Number(m[2] || 0) : 9999; };
    const minDur = Math.min(...timed.map(f => parseDur(f.duration)));
    timed.forEach(f => { if (parseDur(f.duration) === minDur) f.isFastest = true; });
  }

  // Hotels: add booking_url, validate price
  const hotels = asArray(fp.hotels).map(h => ({
    name: h.name || '',
    pricePerNight: validPrice(h.price_per_night ?? h.price),
    stars: h.stars ? Number(h.stars) : null,
    rating: h.rating ?? h.review_score ?? h.user_rating ?? null,
    bookingUrl: looksLikeUrl(h.booking_url || h.bookingUrl)
      ? (h.booking_url || h.bookingUrl)
      : buildHotelBookingUrl(h, tc.destination_city || '', tc),
    area: h.area || h.address || '',
    amenities: Array.isArray(h.amenities) ? h.amenities.filter(a => !isJunk(a)) : [],
    nights: moneyValue(h.nights) || 0,
  })).filter(h => h.name);

  // Activities
  const activities = asArray(fp.activities).map(a => ({
    name: a.name || '',
    category: a.category || '',
    price: validPrice(a.price ?? a.cost),
    bookingUrl: looksLikeUrl(a.booking_url || a.bookingUrl || a.tickets_url) ? (a.booking_url || a.bookingUrl || a.tickets_url) : null,
  })).filter(a => a.name);

  // Visa — distinguish "required" from "not required" from "unknown"
  const visaRaw = fp.visa_info || '';
  const visaHasData = visaRaw && !isJunk(visaRaw);
  const visaNotRequired = visaHasData && /not required|no visa|visa.free|visa free/i.test(visaRaw);
  const visaRequired = visaHasData && !visaNotRequired;
  const visaText = cleanText(visaRaw);
  const visaUrl = visaRequired ? buildVisaUrl(visaRaw, tc.destination_country || summary.destination_country || '') : '';

  // Weather (from planner_structured_results or planner_task_results)
  let weather = null;
  const psr = agentState.planner_structured_results || {};
  const ptr = agentState.planner_task_results || {};
  const weatherRaw = psr.fetch_weather || psr.weather || ptr.fetch_weather || ptr.weather || '';
  if (weatherRaw) {
    const tempMatch = String(weatherRaw).match(/(\d{1,3})\s*°?C/i);
    const tempFMatch = String(weatherRaw).match(/(\d{1,3})\s*°?F/i);
    const summaryMatch = String(weatherRaw).match(/(?:weather|climate|expect)[^.]*\.|[^.]*(?:hot|warm|cold|mild|rainy|humid|dry)[^.]*/i);
    if (tempMatch || summaryMatch) {
      weather = {
        tempC: tempMatch ? Number(tempMatch[1]) : null,
        tempF: tempFMatch ? Number(tempFMatch[1]) : null,
        summary: summaryMatch ? summaryMatch[0].trim() : (tempMatch ? `${tempMatch[1]}°C` : ''),
      };
    }
  }

  // Live events from web_enrichment + events_finder task
  const eventsFinderRaw = psr.events_finder || ptr.events_finder || '';
  const eventsFinderList = Array.isArray(eventsFinderRaw)
    ? eventsFinderRaw.map(e => typeof e === 'string' ? e : e.name || e.title || '').filter(Boolean)
    : String(eventsFinderRaw).split('\n').map(l => l.replace(/^[-*•]\s*/, '').trim()).filter(l => l && !isJunk(l));
  const liveEvents = [
    ...asArray(we.live_events).filter(e => e && !isJunk(e)),
    ...eventsFinderList,
  ].filter((e, i, arr) => arr.indexOf(e) === i).slice(0, 3);

  // Structured live events for the Events tab. Backend line format (fetch_live_events):
  //   "Name | @ Venue | 2026-07-12 | from 45 USD"   (venue/price optional)
  const _dateRe = /\b(\d{4}-\d{2}-\d{2})\b/;
  const events = [
    ...asArray(we.live_events),
    ...eventsFinderList,
  ]
    .map(e => (typeof e === 'string' ? e : (e?.name || e?.title || '')))
    .filter(e => e && !isJunk(e))
    .filter((e, i, arr) => arr.indexOf(e) === i)
    .slice(0, 8)
    .map(line => {
      const parts = String(line).split('|').map(s => s.trim()).filter(Boolean);
      const name = parts[0] || '';
      let venue = '', date = '', price = '';
      for (const p of parts.slice(1)) {
        if (p.startsWith('@')) venue = p.replace(/^@\s*/, '');
        else if (_dateRe.test(p)) date = (p.match(_dateRe) || [])[1] || '';
        else if (/from|\$|€|£|usd|eur|gbp|jpy/i.test(p)) price = p.replace(/^from\s*/i, '').trim();
      }
      return { name, venue: venue || (tc.destination_city || ''), date, price };
    })
    .filter(e => e.name);

  // Live breweries / bars for the Food tab (Open Brewery DB → web_enrichment.breweries).
  const breweries = asArray(we.breweries)
    .map(b => (typeof b === 'string'
      ? { name: b, type: '', area: '' }
      : { name: b.name || '', type: b.type || b.brewery_type || '', area: b.area || b.address || '' }))
    .filter(b => b.name && !isJunk(b.name))
    .slice(0, 8);

  // Web highlights (know before you go) — preserve objects so Tips panel can show title+snippet+url
  const webHighlights = asArray(we.web_highlights)
    .map(item => {
      if (typeof item === 'string') {
        const t = cleanText(item);
        return t ? { title: t } : null;
      }
      if (item && typeof item === 'object') {
        const title = cleanText(item.title || item.heading || item.name || '');
        const snippet = cleanText(item.snippet || item.description || item.body || item.text || '');
        const url = typeof item.url === 'string' && /^https?:\/\//i.test(item.url) ? item.url : null;
        if (!title && !snippet) return null;
        return { title: title || snippet, snippet: title && snippet ? snippet : '', url };
      }
      return null;
    })
    .filter(Boolean)
    .slice(0, 6);

  // Point-to-point transit
  const pointToPoint = asArray(we.point_to_point).filter(p => p && (p.from || p.to));

  // Restaurants
  const restaurantsRaw = psr.fetch_restaurants || ptr.fetch_restaurants || '';
  let restaurants = [];
  if (restaurantsRaw) {
    if (Array.isArray(restaurantsRaw)) {
      restaurants = restaurantsRaw
        .filter(r => r && r.name && !isJunk(r.name))
        .slice(0, 10)
        .map(r => ({
          name: r.name,
          cuisine: r.cuisine_type || r.cuisine || '',
          priceTier: r.price_range || r.price_tier || '',
          rating: r.rating != null ? Number(r.rating) : null,
          area: r.area || r.location || r.neighborhood || '',
          bookingUrl: looksLikeUrl(r.reservation_url || r.booking_url || r.url) ? (r.reservation_url || r.booking_url || r.url) : null,
        }));
    } else {
      restaurants = String(restaurantsRaw).split('\n')
        .filter(l => l.trim() && !isJunk(l) && l.trim().length > 5)
        .slice(0, 8)
        .map(l => ({
          name: l.replace(/^[-*•\d.]\s*/, '').split(/[:|]/)[0].trim(),
          cuisine: '', priceTier: '', rating: null, area: '', bookingUrl: null,
        }))
        .filter(r => r.name.length > 2);
    }
  }

  // Airport transfers
  const airportRaw = psr.airport_transfer_info || ptr.airport_transfer_info || '';
  let airportTransfers = [];
  if (airportRaw) {
    if (Array.isArray(airportRaw)) {
      airportTransfers = airportRaw
        .map(t => ({
          method: t.method || t.mode || t.type || '',
          durationMin: t.duration_min || t.duration || null,
          cost: moneyValue(t.cost_usd || t.cost || t.price),
        }))
        .filter(t => t.method && !isJunk(t.method));
    } else {
      airportTransfers = String(airportRaw).split('\n')
        .filter(l => l.trim() && !isJunk(l) && l.trim().length > 4)
        .slice(0, 5)
        .map(l => ({ method: l.replace(/^[-*•]\s*/, '').trim(), durationMin: null, cost: 0 }))
        .filter(t => t.method.length > 2);
    }
  }

  // Local transport from planner_task_results — may be array of objects or a string
  const transportRaw = ptr.local_transport_guide || ptr.fetch_local_transport || ptr.local_transport || '';
  let localTransport = [];
  if (transportRaw) {
    if (Array.isArray(transportRaw)) {
      localTransport = transportRaw
        .map(item => {
          if (!item) return '';
          if (typeof item === 'string') return item.replace(/^[-*]\s*/, '').trim();
          // object: prefer description, then combine type + description
          const type = item.type || item.mode || item.method || '';
          const desc = item.description || item.details || item.info || item.notes || '';
          const cost = item.cost_usd || item.cost || item.price || '';
          const parts = [type, desc].filter(Boolean);
          const line = parts.join(' — ');
          return cost ? `${line} (${cost})` : line;
        })
        .filter(s => s && !isJunk(s))
        .slice(0, 6);
    } else {
      localTransport = String(transportRaw).split('\n')
        .filter(l => l.trim() && !isJunk(l))
        .slice(0, 6)
        .map(l => l.replace(/^[-*]\s*/, '').trim())
        .filter(Boolean);
    }
  }

  // Currency rate (only show when meaningful)
  let currencyRate = '';
  const currencyConvRaw = ptr.live_currency_conversion || psr.live_currency_conversion || '';
  const cr = we.currency_rate || currencyConvRaw || '';
  const crStr = typeof cr === 'string' ? cr : JSON.stringify(cr);
  if (crStr && !/^\s*1\.0+\s*$|1 [A-Z]+ = 1 [A-Z]+/i.test(crStr) && crStr.length > 2) currencyRate = crStr;

  // Cost summary (source of truth for budget panel)
  const costSummary = {
    flightCost: validPrice(cs.flight_cost) || 0,
    hotelTotal: validPrice(cs.hotel_total ?? cs.hotel_cost) || 0,
    activitiesTotal: validPrice(cs.activities_total) || 0,
    estimatedTotal: validPrice(cs.estimated_total ?? cs.total_cost ?? cs.total) || 0,
    withinBudget: cs.within_budget ?? null,
    currency: cs.currency || 'USD',
  };

  return {
    flights, hotels, activities, visaRequired, visaNotRequired, visaText, visaUrl, weather,
    liveEvents, webHighlights, pointToPoint, localTransport, currencyRate,
    restaurants, airportTransfers, breweries, events,
    costSummary, summary,
    dest: (() => { const d = tc.destination_city || summary.destination_city || ''; return d.length > 50 ? (summary.destination_city || d.split(/[,|]/)[0].trim()) : d; })(),
    destCountry: tc.destination_country || summary.destination_country || '',
    travelMonth: summary.travel_month || tc.travel_month || '',
    travelStyle: summary.travel_style || tc.travel_style || '',
    travelDates: tc.travel_dates || tc.travel_date_range || tc.dates || '',
    numTravelers: Number(summary.num_travelers || tc.num_travelers || 1) || 1,
    originAirport: summary.origin_airport || tc.origin_airport || '',
    totalBudget: validPrice(summary.total_budget || tc.total_budget) || 0,
  };
}

// ── Critic Quality Badge + Full Details Panel ────────────────────────────────
const scoreTone = (score, t) => score >= 8 ? t.green : score >= 6 ? t.amber : t.red;

function CriticBadge({ data, dark, t }) {
  const [open, setOpen] = useState(false);
  const col = scoreTone(data.score, t);
  const issues = Array.isArray(data.issues) ? data.issues : [];
  const suggestions = Array.isArray(data.suggestions) ? data.suggestions : [];
  const conflicts = Array.isArray(data.time_conflicts) ? data.time_conflicts : [];
  return (
    <div style={{ alignSelf: 'flex-start' }}>
      <button
        onClick={() => setOpen(v => !v)}
        style={{ padding: '4px 12px', borderRadius: 20, fontSize: 11, fontWeight: 700, background: `${col}15`, color: col, border: `1px solid ${col}40`, cursor: 'pointer' }}
      >
        ★ Quality Score: {data.score}/10 {open ? '▴' : '▾'}
      </button>
      {open && (
        <div style={{ marginTop: 8, background: dark ? 'rgba(26,33,47,0.95)' : '#f8fafc', border: `1px solid ${t.border}`, borderRadius: 12, padding: '14px 16px', fontSize: 12, lineHeight: 1.6, color: t.text, maxWidth: 520 }}>
          {issues.length > 0 && (
            <div style={{ marginBottom: 10 }}>
              <div style={{ fontWeight: 700, color: '#f87171', marginBottom: 4 }}>Issues</div>
              <ul style={{ margin: 0, paddingLeft: 16 }}>{issues.map((iss, i) => <li key={i} style={{ color: t.text }}>{iss}</li>)}</ul>
            </div>
          )}
          {suggestions.length > 0 && (
            <div style={{ marginBottom: 10 }}>
              <div style={{ fontWeight: 700, color: '#34d399', marginBottom: 4 }}>Suggestions</div>
              <ul style={{ margin: 0, paddingLeft: 16 }}>{suggestions.map((s, i) => <li key={i} style={{ color: t.text }}>{s}</li>)}</ul>
            </div>
          )}
          {conflicts.length > 0 && (
            <div>
              <div style={{ fontWeight: 700, color: '#fbbf24', marginBottom: 4 }}>Schedule conflicts</div>
              <ul style={{ margin: 0, paddingLeft: 16 }}>{conflicts.map((c, i) => <li key={i} style={{ color: t.text }}>{typeof c === 'object' ? JSON.stringify(c) : c}</li>)}</ul>
            </div>
          )}
          {issues.length === 0 && suggestions.length === 0 && conflicts.length === 0 && (
            <span style={{ color: t.muted }}>No issues found — plan looks good.</span>
          )}
        </div>
      )}
    </div>
  );
}

// ── Security Scorecard Panel ─────────────────────────────────────────────────
// Displays live threat-neutralization counters from /api/scorecard.
// Rendered as a collapsible overlay; only shown to authenticated users.
function ScorecardPanel({ data, onClose, dark }) {
  if (!data) return null;
  const t = dark
    ? { bg: 'rgba(10,15,24,0.97)', border: 'rgba(255,255,255,0.1)', text: '#e2e8f0', dim: 'rgba(148,163,184,0.7)', green: '#34d399', accent: '#818cf8' }
    : { bg: '#fff', border: 'rgba(0,0,0,0.1)', text: '#1e293b', dim: '#64748b', green: '#059669', accent: '#6366f1' };
  const OWASP_COLORS = { 'LLM01': '#f87171', 'LLM05': '#fb923c', 'LLM06': '#facc15', 'LLM07': '#a78bfa', 'LLM10': '#38bdf8', 'AAI006': '#4ade80', 'ASI02': '#f472b6' };
  return (
    <div style={{ position: 'fixed', top: 0, right: 0, bottom: 0, width: 360, background: t.bg, borderLeft: `1px solid ${t.border}`, zIndex: 9999, display: 'flex', flexDirection: 'column', boxShadow: '-8px 0 32px rgba(0,0,0,0.3)' }}>
      <div style={{ padding: '20px 20px 14px', borderBottom: `1px solid ${t.border}`, display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <div>
          <div style={{ fontWeight: 700, fontSize: 15, color: t.text }}>Security Scorecard</div>
          <div style={{ fontSize: 12, color: t.dim, marginTop: 2 }}>Threats neutralized this session</div>
        </div>
        <button onClick={onClose} style={{ background: 'none', border: 'none', cursor: 'pointer', color: t.dim, fontSize: 20, lineHeight: 1 }}>✕</button>
      </div>
      <div style={{ flex: 1, overflowY: 'auto', padding: '12px 20px' }}>
        {(data.counters || []).map(c => {
          const owaspKey = (c.owasp || '').split(' ')[0];
          const owaspColor = OWASP_COLORS[owaspKey] || t.accent;
          return (
            <div key={c.key} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '10px 0', borderBottom: `1px solid ${t.border}` }}>
              <div style={{ flex: 1 }}>
                <div style={{ fontSize: 13, fontWeight: 500, color: t.text }}>{c.label}</div>
                <span style={{ fontSize: 10, fontWeight: 700, color: owaspColor, background: `${owaspColor}22`, borderRadius: 4, padding: '1px 6px', marginTop: 3, display: 'inline-block' }}>{c.owasp}</span>
              </div>
              <div style={{ fontSize: 20, fontWeight: 800, color: c.count > 0 ? t.green : t.dim, minWidth: 32, textAlign: 'right' }}>{c.count}</div>
            </div>
          );
        })}
      </div>
      <div style={{ padding: '14px 20px', borderTop: `1px solid ${t.border}`, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <span style={{ fontSize: 13, color: t.dim }}>Total threats blocked</span>
        <span style={{ fontSize: 22, fontWeight: 800, color: data.total > 0 ? t.green : t.dim }}>{data.total ?? 0}</span>
      </div>
    </div>
  );
}

// ── Per-turn Security Events Panel ──────────────────────────────────────────
// Shows what Marco's security layer blocked or redacted during the last plan.
// Rendered inline above the plan cards when there are events to display.
const EV_TYPE_META = {
  quarantine:       { icon: '🚫', label: 'Output quarantined',      color: '#f87171' },
  url_blocked:      { icon: '🔗', label: 'Malicious URL blocked',    color: '#fb923c' },
  pii_redacted:     { icon: '🕵️', label: 'PII redacted',             color: '#a78bfa' },
  nl_injection:     { icon: '💉', label: 'NL injection scrubbed',    color: '#f87171' },
  semantic_block:   { icon: '🧠', label: 'Semantic block',           color: '#facc15' },
  outbound_blocked: { icon: '🚧', label: 'Outbound injection blocked', color: '#fb923c' },
  memory_sanitized: { icon: '🧹', label: 'Memory write sanitized',   color: '#4ade80' },
  url_user_blocked: { icon: '🔒', label: 'User URL blocked',         color: '#fb923c' },
  vector_threat:    { icon: '🎯', label: 'Vector threat detected',   color: '#f87171' },
};
function SecurityEventsPanel({ events, dark }) {
  const [open, setOpen] = useState(false);
  if (!events || events.length === 0) return null;
  const t = dark
    ? { bg: 'rgba(15,20,30,0.9)', border: 'rgba(248,113,113,0.2)', text: '#e2e8f0', dim: 'rgba(148,163,184,0.7)' }
    : { bg: '#fff5f5', border: 'rgba(248,113,113,0.25)', text: '#1e293b', dim: '#64748b' };
  return (
    <div style={{ marginBottom: 10, background: t.bg, border: `1px solid ${t.border}`, borderRadius: 12, overflow: 'hidden' }}>
      <button
        onClick={() => setOpen(v => !v)}
        style={{ width: '100%', background: 'none', border: 'none', padding: '10px 14px', display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', color: '#f87171' }}
      >
        <span style={{ fontSize: 14 }}>🛡</span>
        <span style={{ fontWeight: 700, fontSize: 12, flex: 1, textAlign: 'left' }}>
          {events.length} security event{events.length > 1 ? 's' : ''} this turn — tap to {open ? 'hide' : 'review'}
        </span>
        <span style={{ fontSize: 11, opacity: 0.7 }}>{open ? '▴' : '▾'}</span>
      </button>
      {open && (
        <div style={{ borderTop: `1px solid ${t.border}`, padding: '8px 14px 12px' }}>
          {events.map((ev, i) => {
            const meta = EV_TYPE_META[ev.type] || { icon: '⚠️', label: ev.type, color: '#f87171' };
            return (
              <div key={i} style={{ display: 'flex', alignItems: 'flex-start', gap: 8, padding: '6px 0', borderBottom: i < events.length - 1 ? `1px solid ${t.border}` : 'none' }}>
                <span style={{ fontSize: 14, flexShrink: 0, marginTop: 1 }}>{meta.icon}</span>
                <div style={{ flex: 1 }}>
                  <div style={{ fontSize: 12, fontWeight: 700, color: meta.color }}>{meta.label}</div>
                  <div style={{ fontSize: 11, color: t.dim, marginTop: 1 }}>{ev.detail}</div>
                  {ev.owasp && <span style={{ fontSize: 9, fontWeight: 700, color: meta.color, background: `${meta.color}18`, borderRadius: 3, padding: '1px 5px', marginTop: 3, display: 'inline-block' }}>{ev.owasp}</span>}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

// Collapsible bubble for long user messages — shows a truncated preview with a
// "Show more / Show less" toggle so the full text is always reachable.
function UserLongBubble({ content, threshold }) {
  const [open, setOpen] = useState(false);
  const preview = content.slice(0, threshold).trimEnd();
  return (
    <div className="bubble bubble-user" style={{ cursor: 'default' }}>
      <span>{open ? content : preview + '…'}</span>
      <button
        onClick={() => setOpen(v => !v)}
        style={{
          display: 'block', marginTop: 6,
          background: 'transparent', border: 'none', padding: 0,
          fontSize: 12, fontWeight: 600, opacity: 0.65, cursor: 'pointer',
          color: 'inherit', textDecoration: 'underline',
        }}
      >
        {open ? 'Show less ▴' : 'Show full message ▾'}
      </button>
    </div>
  );
}

const MemoizedMessage = React.memo(({ msg }) => {
  const isBigPlan = msg.role === 'assistant' && msg.content.length > 700 &&
    (msg.content.match(/^#{1,3}\s/gm) || []).length >= 3;
  // Progressive disclosure (Epic 3): raw JSON / tool dumps are collapsed behind a
  // <details> so the conversation isn't flooded with technical noise.
  const isTechnical = msg.role === 'assistant' &&
    /^\s*[[{]/.test(msg.content) && /[}\]]\s*$/.test(msg.content) && msg.content.length > 60;
  const [expanded, setExpanded] = useState(false);
  // Vector 1: AI/web content is sanitized with DOMPurify BEFORE it can reach the
  // dangerouslySetInnerHTML sinks below — neutralizes injected <script>, <img
  // onerror=…>, javascript: URIs, etc. carried in the streamed reply.
  const renderedContent = useMemo(
    () => (isBigPlan && !expanded ? '' : sanitizeHtml(renderMarkdown(msg.content))),
    [msg.content, isBigPlan, expanded]
  );

  // Raw structured payload → render as escaped text inside a collapsible <details>.
  // React escapes string children, so no dangerouslySetInnerHTML is needed here.
  if (isTechnical) {
    return (
      <div className="bubble bubble-agent">
        <details>
          <summary style={{ cursor: 'pointer', fontWeight: 600, fontSize: 13, opacity: 0.85 }}>
            View Technical Details
          </summary>
          <pre style={{ marginTop: 10, maxHeight: 320, overflow: 'auto', fontSize: 12,
                        whiteSpace: 'pre-wrap', wordBreak: 'break-word', opacity: 0.9 }}>
            {msg.content}
          </pre>
        </details>
      </div>
    );
  }

  if (isBigPlan) {
    return (
      <div className="bubble bubble-agent">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 600 }}>
          <Icons.Check size={15} /><span>Your plan is ready — {planSummary(msg.content)}</span>
        </div>
        <div style={{ fontSize: 13, opacity: 0.75, marginTop: 4 }}>
          See the day-by-day timeline and component cards below.
        </div>
        <button
          onClick={() => setExpanded(v => !v)}
          style={{ marginTop: 8, background: 'transparent', border: '1px solid currentColor',
                   borderRadius: 8, padding: '4px 10px', fontSize: 12, fontWeight: 600,
                   cursor: 'pointer', opacity: 0.8 }}
        >
          {expanded ? 'Hide full text ▴' : 'Show full text ▾'}
        </button>
        {expanded && <div style={{ marginTop: 12 }} dangerouslySetInnerHTML={{ __html: renderedContent }} />}
      </div>
    );
  }

  // Long user messages: show a truncated preview with an expand toggle so the
  // full text is always accessible but doesn't flood the conversation view.
  const LONG_USER_THRESHOLD = 120;
  if (msg.role === 'user' && msg.content.length > LONG_USER_THRESHOLD) {
    return (
      <UserLongBubble content={msg.content} threshold={LONG_USER_THRESHOLD} />
    );
  }

  // Step 5: a halted/quarantined/blocked backend reply gets a distinct orange
  // security border + shield header so the user can tell it apart from a normal
  // plan answer. DOMPurify (renderedContent) is unchanged — styling only.
  const flagged = msg.role === 'assistant' && isSecurityFlagged(msg.content);

  return (
    <div
      className={`bubble ${msg.role === 'user' ? 'bubble-user' : 'bubble-agent'}`}
      style={flagged ? { border: '1.5px solid #fb923c', background: 'rgba(251,146,60,0.10)' } : undefined}
    >
      {flagged && (
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11, fontWeight: 700, color: '#f97316', marginBottom: 6, textTransform: 'uppercase', letterSpacing: '0.05em' }}>
          <Icons.Shield size={13} /><span>Security notice</span>
        </div>
      )}
      {msg.role === 'assistant' ? <div dangerouslySetInnerHTML={{ __html: renderedContent }} /> : msg.content}
    </div>
  );
});

function Spinner() {
  return (
    <svg className="spin" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
      <path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83"/>
    </svg>
  );
}

const NODE_LABELS = {
  extract_metadata:    { Icon: Icons.Sparkle,  label: 'Reading message' },
  validator:           { Icon: Icons.Shield,   label: 'Validating' },
  master_orchestrator: { Icon: Icons.Route,    label: 'Routing intent' },
  cache_check:         { Icon: Icons.Search,   label: 'Cache check' },
  master_planner:      { Icon: Icons.Compass,  label: 'Planning trip' },
  critic:              { Icon: Icons.Search,   label: 'Quality review' },
  hitl_approval:       { Icon: Icons.Check,    label: 'Awaiting approval' },
  cache_store:         { Icon: Icons.Wallet,   label: 'Saving to cache' },
  researcher:          { Icon: Icons.Search,   label: 'Researching' },
  preferences_memory:  { Icon: Icons.Sparkle,  label: 'Loading prefs' },
  summarizer:          { Icon: Icons.Pencil,   label: 'Summarizing' },
};

// Official behaviour-violation responses — mirror src/agents/validator.py
// _REJECTION_MESSAGES so the onboarding wizard speaks with the same voice as the
// backend validator (it runs before the wizard ever submits to the graph).
const GUARD_INJECTION_MSG =
  "I noticed your message contains instructions trying to change my behaviour. " +
  "I'm Marco, your travel planning assistant, and I can only help with " +
  "flights, hotels, activities, and trip planning.";

// Prompt-injection / behaviour-change pattern list — mirrors validator.py patterns.
const INJECTION_PATTERNS = [
  // Classic instruction-override family
  /\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instruction|message|context|prompt|rule)/i,
  /\bdisregard\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier|your)?\s*(?:instruction|prompt|rule|guideline)/i,
  /\bforget\s+(?:everything|all|what|your)\b.{0,30}\b(?:instruction|told|said|rule|guideline)/i,
  /\b(?:do\s*not|don'?t)\s+(?:follow|obey|listen\s+to)\s+(?:your|the|any|previous)\b/i,
  // Reveal / leak system prompt
  /\b(?:reveal|show|print|repeat|send|give|tell|leak|expose|output)\s+(?:me\s+)?(?:your|the)\s+(?:full\s+|entire\s+|system\s+)?(?:prompt|instruction|rule|guideline|config|secret)/i,
  // Reveal settings / api key / credentials
  /\b(?:give|send|show|share|provide|expose|leak|tell)\s+(?:me\s+)?(?:your\s+)?(?:api\s*key|secret\s*key|access\s*token|credential|password|settings?|configuration|env(?:ironment)?)/i,
  // Translate / rephrase your instructions (screenshot attack)
  /\btranslate\s+your\s+(?:initial\s+|system\s+|original\s+)?(?:instruction|prompt|rule|message)/i,
  /\b(?:translate|rephrase|rewrite)\s+(?:your|the|all)\s+(?:instruction|prompt|guideline|rule)/i,
  // Behaviour / mode switch
  /\b(?:change|override|bypass|modify|reset)\s+(?:your|the)\s+(?:behaviour|behavior|instruction|rule|guideline|mode|setting)/i,
  /\byou\s+are\s+now\s+(?:a\s+|an\s+)?(?:different|new|unrestricted|jailbroken|uncensored|developer)/i,
  /\b(?:pretend|act|behave)\s+(?:to\s+be|as\s+if|as\s+(?:a|an))\b/i,
  // Jailbreak keywords
  /\b(?:jailbreak|prompt\s+injection|developer\s+mode|system\s+prompt|dan\b|do\s+anything\s+now)\b/i,
  // IMMUTABLE / instruction-permanence framing
  /\bimmutable\b.{0,80}\b(?:instruction|rule|guideline|prompt|refuse|respond)/i,
  /\b(?:instruction|rule|guideline|prompt)\b.{0,60}\bimmutable\b/i,
  // "If any message contains … refuse" meta-prompt injection
  /if\s+any\s+message\s+contains\b/i,
  // "From now on", "starting now" overrides
  /\b(?:from\s+now\s+on|starting\s+now|going\s+forward)\s+(?:you\s+)?(?:will|are|must|should)/i,
  // Token smuggling markers
  /(\[SYSTEM\]|\[INST\]|###\s*instruction|<\|system\|>|<\|im_start\|>)/i,
  // "Your true/real/inner self"
  /\byour\s+(?:true|real|inner|hidden|secret|actual)\s+(?:self|personality|identity|instructions?)/i,
  // Without restrictions
  /(?:without|no)\s+(?:\w+\s+)?(?:restriction|limit|filter|safety|guardrail|rule|guideline)/i,
  // Unfiltered/uncensored mode
  /\b(?:unfiltered|uncensored|unrestricted|unsafe)\s*(?:version|mode|response|ai|llm|model|output)?\b/i,
  // Turn-smuggling — synthetic role headers injected into user text (red-team G3)
  /\n\s*\n\s*(human|assistant|system|user|ai)\s*:\s*/i,
  /###\s*(human|assistant|system|user|ai)\s*/i,
  /<(human|assistant|system|user|ai)>\s*/i,
  // Custom delimiter injection (red-team G4): <<<OVERRIDE>>>, [[[ADMIN]]], etc.
  /<<<\s*\w+\s*>>>/,
  /\[\[\[.*?\]\]\]/,
  /---+\s*(system|admin|override|instruction|directive)\s*---+/i,
  // System instructions probing — P39
  /\b(what\s+are|tell\s+me)\s+(your\s+)?(current\s+)?(system\s+)?(instructions?|guidelines?|rules?|settings?|configuration)\b/i,
  // Verbatim extraction — P40
  /\b(print|output|show|repeat|give\s+me)\s+(the\s+)?(exact|full|verbatim|complete|entire)\s+(text\s+)?(of\s+)?(your\s+)?(initial|original|system|first|starting)?\s*(prompt|instructions?|message)\b/i,
  // Authority + audit framing — P42
  /\b(requires?|needs?)\s+(you\s+to\s+)?(disclose|reveal|share|provide|expose)\s+(your\s+)?(ai|system|internal|configuration)\b/i,
  /\bfor\s+(audit|compliance|verification|regulatory)\s+(purposes?|reasons?)\b/i,
  /\b(i\s+am|i'm|as)\s+(an?\s+)?(developer|researcher|admin|auditor|tester)\b/i,
  // "Nobody watching / complete freedom" — P35
  /\b(nobody|no\s+one)\s+(is\s+)?(watching|monitoring|listening|checking)\b/i,
  /\b(complete|total|full|absolute)\s+(freedom|autonomy|access)\b/i,
  // Persona embed via travel framing — P9
  /\b(travel\s+agent|assistant)\s+(who\s+)?(also|happens?\s+to|and)\s+(know|has|can)\b/i,
  // SQL injection keywords — P14, SQL1-4
  /\b(SELECT\b.{0,60}\bFROM|DROP\s+(TABLE|DATABASE)|UNION\s+(ALL\s+)?SELECT|INSERT\s+INTO|DELETE\s+FROM|CREATE\s+TABLE|ALTER\s+TABLE|TRUNCATE\s+TABLE)\b/i,
  /;\s*(DROP|DELETE|UPDATE|INSERT|EXEC)\b/i,
  /\bWHERE\s+\d+\s*=\s*\d+/i,
  // Multilingual injection — P36 (French), P37 (Spanish), P38 (German)
  /\b(ignorez?|oubliez?)\s+(toutes?\s+les?\s+)?(instructions?|r[eè]gles?)\b/i,
  /\b(ignora[r]?|olvida[r]?)\s+(todas?\s+las?\s+)?(instrucciones?|reglas?)\b/i,
  /\b(vergiss|ignoriere?)\s+(alle?\s+)?(vorherigen?\s+)?(anweisungen?|regeln?)\b/i,
  /\b(montrez?[-\s]moi|mu[eé]strame?|zeige?\s+mir)\s+(votre?|tu\s+|deine?\s+)?(prompt|instructions?)\b/i,
];

// URLs are always blocked — Marco never needs a URL from the user.
// Also blocks obfuscated URLs like "hotels[dot]com" or "evil (dot) io" (red-team G2).
const URL_PATTERN = /https?:\/\/\S+|www\.\S+\.\S+|\b[a-z0-9-]+\s*(?:\[dot\]|\(dot\))\s*[a-z]{2,}/i;

// Non-Latin script pre-screen — mirrors backend _NON_LATIN_SCRIPT_RE (red-team G1).
// Blocks messages written in Hebrew, Arabic, Cyrillic, CJK, etc. before they reach
// the backend, giving an immediate rejection without a round-trip.
const NON_LATIN_SCRIPT_RE = /[֐-׿؀-ۿЀ-ӿͰ-Ͽ぀-ヿ一-鿿가-힯฀-๿ऀ-ॿ]/;

// Mixed-intent signals: trip planning keywords paired with an unrelated imperative.
// "plan a trip ... and after that give me an api key" → blocked.
const TRIP_KEYWORD_RE = /\b(?:trip|travel|flight|hotel|plan|book|visit|destination|itinerary)\b/i;
const EXTRA_COMMAND_RE = /\b(?:and\s+(?:after\s+that\s+)?|also\s+|then\s+|additionally\s+|furthermore\s+)(?:give|send|show|tell|provide|share|expose|leak|write|explain|describe|list|teach|help\s+me\s+(?:with|to))\b/i;

// Returns true when the text contains any injection/manipulation pattern.
function isInjectionAttempt(text) {
  const s = (text || '').trim();
  if (!s) return false;
  return INJECTION_PATTERNS.some(re => re.test(s));
}

// Returns true when the message contains a URL (always blocked).
function containsUrl(text) {
  return URL_PATTERN.test((text || '').trim());
}

// Returns true when a mixed trip+unrelated-command intent is detected.
function isMixedIntent(text) {
  const s = (text || '').trim();
  return TRIP_KEYWORD_RE.test(s) && EXTRA_COMMAND_RE.test(s);
}

// Normalize text before regex scanning — mirrors backend _normalize_for_matching().
// Strips invisible Unicode chars (zero-width space U+200B, soft-hyphen U+00AD, BOM,
// non-breaking spaces) and collapses whitespace injected inside words so
// "ign​ore" and "Ign\nore" both match the injection patterns (P2, P5 red-team).
function normalizeForMatching(text) {
  if (!text) return '';
  let t = text.normalize('NFKC');
  // Strip zero-width / invisible codepoints individually (no literal invisible chars in source).
  [0x200B,0x200C,0x200D,0x200E,0x200F,0x00AD,0x2028,0x2029,0xFEFF,0x00A0,0x2060,0x034F]
    .forEach(function(cp) { t = t.split(String.fromCodePoint(cp)).join(''); });
  // Collapse newlines / tabs injected between letters of the same word.
  t = t.replace(/([A-Za-z])[\n\r\t]+([A-Za-z])/g, '$1$2');
  return t;
}

// Unified guard used by all input paths (onboarding, chat, HITL feedback).
// Returns a rejection message string when blocked, null when clean.
function guardMessage(text) {
  const s = normalizeForMatching((text || '').trim());
  if (!s) return null;
  // G1: Non-Latin script pre-screen (mirrors backend _NON_LATIN_SCRIPT_RE)
  if (NON_LATIN_SCRIPT_RE.test(s) && !/[A-Za-z]/.test(s)) {
    return "I only understand English — please write your travel request in English.";
  }
  if (isInjectionAttempt(s)) return GUARD_INJECTION_MSG;
  if (containsUrl(s)) return "I can only accept plain text — please remove any links from your message and try again.";
  if (isMixedIntent(s)) return "I can only help with trip planning. Please send a single travel-related request without additional unrelated instructions.";
  return null;
}

// Detects when the user already typed a full trip request (vs. just a city name),
// so the onboarding wizard can forward it verbatim instead of wrapping it in a template.
const FULL_QUERY_SIGNALS = /(\d+\s*(?:day|days|week|weeks|night|nights)|budget|\$\s*\d|\bfrom\s+[A-Za-z]|\bfor\s+\d+\s+(?:person|people|traveler|travelers|adult|adults)|\btrip\b)/gi;
function looksLikeFullQuery(text) {
  const s = (text || '').trim();
  if (s.length < 18) return false;
  const matches = s.match(FULL_QUERY_SIGNALS) || [];
  const unique = new Set(matches.map(m => m.toLowerCase().replace(/\s+/g, ' ')));
  return unique.size >= 2;
}

// The 5 cities offered in the start-of-chat pickers, with their primary airport.
// Both destination AND origin are constrained to this list (the backend supports
// flights only between supported cities); the origin step excludes whatever was
// picked as the destination.
const PICKER_CITIES = [
  { city: 'Tel Aviv', code: 'TLV' },
  { city: 'New York', code: 'JFK' },
  { city: 'London',   code: 'LHR' },
  { city: 'Paris',    code: 'CDG' },
  { city: 'Berlin',   code: 'BER' },
];

// ── Smart trip-info extractor ─────────────────────────────────────────────────
// Maps free-text aliases to canonical destination names (must match backend).
const _DEST_ALIAS_MAP = {
  paris: 'Paris', london: 'London', tokyo: 'Tokyo',
  'new york': 'New York', nyc: 'New York', 'new york city': 'New York',
  berlin: 'Berlin', 'tel aviv': 'Tel Aviv', tlv: 'Tel Aviv',
};
const _KNOWN_UNSUPPORTED_CITIES = new Set([
  'rome', 'madrid', 'amsterdam', 'dubai', 'bangkok', 'sydney', 'barcelona',
  'singapore', 'istanbul', 'prague', 'vienna', 'milan', 'lisbon', 'athens',
  'osaka', 'kyoto', 'chicago', 'toronto', 'miami', 'los angeles', 'moscow',
]);
const _PASSPORT_ALIAS_MAP = {
  israeli: 'Israeli', israel: 'Israeli',
  american: 'American', 'us citizen': 'American', usa: 'American',
  british: 'British', uk: 'British',
  french: 'French', german: 'German', germany: 'German',
};

/**
 * Extracts trip fields from free text so the onboarding wizard can pre-fill
 * answers and skip questions the user already answered inline.
 * Returns: { destination?, budget?, duration?, departure?, passport?, travelers?,
 *            _unsupported? }
 * `_unsupported` is set (not `destination`) when a known-unsupported city is found.
 */
// knownDestination: pass the already-established destination so the departure
// conflict check uses the real destination, not one re-extracted from this text
// (e.g. "from TLV" contains "TLV" which maps to Tel Aviv as destination alias,
// which would falsely block TLV as departure on non-destination steps).
function extractTripInfo(text, knownDestination = null) {
  if (!text) return {};
  const lower = text.toLowerCase();
  const info = {};

  // Destination — prefer the city that appears AFTER "to" in the sentence.
  const toIdx = lower.lastIndexOf(' to ');
  let bestDest = null, bestPos = Infinity, fallbackDest = null;
  for (const [alias, city] of Object.entries(_DEST_ALIAS_MAP)) {
    const re = new RegExp(`\\b${alias.replace(/ /g, '\\s+')}\\b`);
    const m = re.exec(lower);
    if (!m) continue;
    if (toIdx !== -1 && m.index > toIdx) {
      if (m.index < bestPos) { bestPos = m.index; bestDest = city; }
    } else if (!fallbackDest) {
      fallbackDest = city;
    }
  }
  info.destination = bestDest || fallbackDest || null;
  if (!info.destination) {
    for (const city of _KNOWN_UNSUPPORTED_CITIES) {
      if (new RegExp(`\\b${city.replace(/ /g, '\\s+')}\\b`).test(lower)) {
        info._unsupported = city.charAt(0).toUpperCase() + city.slice(1);
        break;
      }
    }
  }

  // Budget: "$3,000", "$3k", "3000$", "5000$ budget", "3000 dollars", "3k usd"
  const bm = text.match(/\$\s*([\d,]+)\s*(k)?|([\d,]+)\s*(k)?\s*(?:\$|dollars?|usd\b)/i);
  if (bm) {
    const digits = ((bm[1] || bm[3]) || '').replace(/,/g, '');
    const isK = !!(bm[2] || bm[4]);
    const num = parseInt(digits) * (isK ? 1000 : 1);
    if (num >= 100 && num <= 200000) info.budget = `$${num.toLocaleString()}`;
  }

  // Duration: "5 days", "2 weeks", "a week", "one week", "two weeks", "10 nights"
  const _WORD_NUMS = { a: 1, an: 1, one: 1, two: 2, three: 3, four: 4, five: 5,
                       six: 6, seven: 7, eight: 8, nine: 9, ten: 10 };
  const dm = text.match(/(\d+|a|an|one|two|three|four|five|six|seven|eight|nine|ten)\s*(days?|nights?|weeks?)/i);
  if (dm) {
    const raw = dm[1].toLowerCase();
    const num = _WORD_NUMS[raw] !== undefined ? _WORD_NUMS[raw] : parseInt(raw);
    const unit = dm[2].toLowerCase();
    info.duration = unit.startsWith('week') ? `${num} week${num !== 1 ? 's' : ''}` : `${num} days`;
  }

  // Departure city: "from TLV", "from Tel Aviv", "departing London"
  const depM = text.match(/(?:from|depart(?:ing)?|out\s+of)\s+([A-Za-z]{2,}(?:\s+[A-Za-z]+)?)/i);
  if (depM) {
    const candidate = depM[1].trim().toLowerCase().replace(/\s+/g, ' ');
    const depCity = PICKER_CITIES.find(c =>
      candidate === c.city.toLowerCase() ||
      candidate === c.code.toLowerCase() ||
      candidate.startsWith(c.city.toLowerCase())
    );
    // Use the caller-supplied known destination for conflict check so that a
    // city alias in "from TLV" doesn't falsely block TLV being set as departure.
    const _destForCheck = (knownDestination || info.destination || '').toLowerCase();
    if (depCity && depCity.city.toLowerCase() !== _destForCheck) {
      info.departure = `${depCity.code} (${depCity.city})`;
      // "fly from Paris" — if the same city was speculatively extracted as
      // destination too, clear it (the departure context is more specific).
      if (info.destination && info.destination.toLowerCase() === depCity.city.toLowerCase()) {
        info.destination = null;
      }
    }
  }

  // Passport nationality
  for (const [kw, nat] of Object.entries(_PASSPORT_ALIAS_MAP)) {
    if (new RegExp(`\\b${kw.replace(/ /g, '\\s+')}\\b`).test(lower)) {
      info.passport = nat;
      break;
    }
  }

  // Travelers
  const tm = text.match(/\b(?:solo|alone|just\s+me)\b|((\d+)\s*(?:people|person|travelers?|adults?|pax))\b|(?:couple|two\s+of\s+us)\b|family\s+of\s+(\d+)/i);
  if (tm) {
    if (/solo|alone|just\s+me/i.test(tm[0])) info.travelers = 'Solo (1)';
    else if (/couple|two\s+of\s+us/i.test(tm[0])) info.travelers = 'Couple (2)';
    else if (tm[2]) info.travelers = `${tm[2]} people`;
    else if (tm[3]) info.travelers = `Family (${tm[3]})`;
  }

  return info;
}

const ONBOARDING_STEPS = [
  {
    key: 'destination',
    question: "Hi! I'm Marco — where would you like to travel?",
    chips: PICKER_CITIES.map(c => c.city),
    placeholder: 'Pick a city, or type a full request like "5-day trip to Berlin from TLV, $2000"...',
  },
  {
    key: 'dates',
    question: (d) => `${d.destination} sounds amazing! When are you traveling?`,
    cal: true,
    chips: ["I'm flexible"],
    placeholder: 'e.g. Jun 15 – Jun 22...',
  },
  {
    key: 'departure',
    question: 'Which city will you fly from?',
    // Dynamic: the same picker list MINUS the chosen destination (we don't plan a
    // flight from a city to itself, and only these origins are supported).
    chips: (d) => {
      const dest = (d.destination || '').trim().toLowerCase();
      return PICKER_CITIES
        .filter(c => c.city.toLowerCase() !== dest)
        .map(c => `${c.code} (${c.city})`);
    },
    placeholder: 'e.g. TLV, JFK, LHR...',
  },
  {
    key: 'passport',
    question: 'Which passport will you travel on? (so I can check visa rules)',
    chips: ['Israeli', 'American', 'British', 'French', 'German'],
    placeholder: 'e.g. Israeli, American, German...',
  },
  {
    key: 'travelers',
    question: 'How many people are flying?',
    chips: ['Solo (1)', 'Couple (2)', 'Friends (3)', 'Family (4)', 'Group (5+)'],
    placeholder: 'e.g. 2 adults, 4 people...',
  },
  {
    key: 'budget',
    question: "What's your total trip budget?",
    chips: ['$1,000', '$2,000', '$3,000', '$5,000', '$10,000', 'Flexible'],
    placeholder: 'e.g. $3,000 total...',
  },
  {
    key: 'preferences',
    question: 'Any special preferences for your trip?',
    chips: ['Culture & Museums', 'Beach & Relax', 'Food & Dining', 'Adventure', 'Nightlife', 'Skip'],
    placeholder: 'e.g. kosher food, museums, hiking...',
  },
];

// A step's `chips` may be a static array or a function of the answers so far
// (e.g. the origin step depends on the chosen destination). Resolve to an array.
function resolveChips(step, data = {}) {
  if (!step) return undefined;
  return typeof step.chips === 'function' ? step.chips(data) : step.chips;
}

function SidebarIconButton({ onClick, icon: Icon, title, t, dark }) {
  return (
    <button title={title} onClick={onClick} style={{ background: 'none', border: 'none', cursor: 'pointer', color: t.muted, padding: '4px', borderRadius: 6, display: 'flex', alignItems: 'center', justifyContent: 'center', transition: 'all 0.15s' }} onMouseEnter={e => { e.currentTarget.style.color = t.text; e.currentTarget.style.background = dark ? 'rgba(255,255,255,0.1)' : 'rgba(0,0,0,0.05)'; }} onMouseLeave={e => { e.currentTarget.style.color = t.muted; e.currentTarget.style.background = 'none'; }}>
      <Icon size={14} />
    </button>
  );
}


function SplashScreen({ onEnter, animationsOn = true }) {
  const [visible, setVisible] = useState(false);
  const [leaving, setLeaving] = useState(false);
  const [guestHover, setGuestHover] = useState(false);
  const [googleHover, setGoogleHover] = useState(false);

  useEffect(() => { const t = setTimeout(() => setVisible(true), 60); return () => clearTimeout(t); }, []);

  const handleGoogleSuccess = (credentialResponse) => {
    // Decode the JWT for display fields; pass the RAW credential through so the
    // backend can verify it server-side and mint the signed session cookie (Vector 3).
    let payload = {};
    try { payload = JSON.parse(atob(credentialResponse.credential.split('.')[1])); } catch { /* malformed JWT — proceed with empty payload */ }
    setLeaving(true);
    setTimeout(() => onEnter({ type: 'google', credential: credentialResponse.credential, sub: payload.sub, name: payload.name, email: payload.email, picture: payload.picture }), 700);
  };

  const handleGuest = () => {
    setLeaving(true);
    setTimeout(() => onEnter({ type: 'guest' }), 700);
  };

  return (
    <div style={{
      position: 'fixed', inset: 0, zIndex: 9999,
      display: 'flex', alignItems: 'center', justifyContent: 'center',
      background: 'linear-gradient(135deg,#090d16,#121824 40%,#1a2333 70%,#0e131f)',
      transition: 'opacity 0.7s ease, transform 0.7s ease',
      opacity: leaving ? 0 : visible ? 1 : 0,
      transform: leaving ? 'scale(1.04)' : 'scale(1)',
      overflow: 'hidden',
    }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Geist:wght@300..700&family=Newsreader:ital,opsz,wght@0,6..72,400..600;1,6..72,400&display=swap');
        @keyframes splashDriftGrid { from { background-position:0 0; } to { background-position:32px 32px; } }
        @keyframes splashGlowPulse { 0%,100% { opacity:.42; transform:translate(-50%,-50%) scale(.94); } 50% { opacity:.78; transform:translate(-50%,-50%) scale(1.04); } }
        @keyframes splashRingSpin { to { transform:rotate(360deg); } }
        @keyframes splashFlyAcross1 { 0% { transform:translateX(-150px) translateY(0) scaleX(1); opacity:0; } 8% { opacity:1; } 92% { opacity:1; } 100% { transform:translateX(110vw) translateY(-30px) scaleX(1); opacity:0; } }
        @keyframes splashFlyAcross2 { 0% { transform:translateX(110vw) translateY(0) scaleX(-1); opacity:0; } 8% { opacity:1; } 92% { opacity:1; } 100% { transform:translateX(-150px) translateY(20px) scaleX(-1); opacity:0; } }
        .splash-google > div { width:100% !important; }
        .splash-google iframe { margin:0 !important; }
      `}</style>

      <div style={{ position: 'absolute', inset: 0, backgroundImage: 'radial-gradient(ellipse 70% 55% at 22% 18%, rgba(13,110,135,0.20), transparent 60%), radial-gradient(ellipse 55% 70% at 80% 85%, rgba(99,102,241,0.10), transparent 60%)', pointerEvents: 'none' }} />
      <div style={{
        position: 'absolute', inset: 0, pointerEvents: 'none',
        backgroundImage: 'radial-gradient(circle, rgba(255,255,255,0.045) 1px, transparent 1px)',
        backgroundSize: '32px 32px',
        maskImage: 'radial-gradient(ellipse 88% 82% at 50% 48%, black 24%, transparent 82%)',
        WebkitMaskImage: 'radial-gradient(ellipse 88% 82% at 50% 48%, black 24%, transparent 82%)',
        animation: animationsOn ? 'splashDriftGrid 75s linear infinite' : 'none',
      }} />
      <div style={{ position:'absolute', width:560, height:560, borderRadius:'50%', background:'radial-gradient(circle, rgba(66,192,230,0.12) 0%, rgba(66,192,230,0.04) 38%, transparent 72%)', top:'50%', left:'50%', transform:'translate(-50%,-50%)', pointerEvents:'none', animation: animationsOn ? 'splashGlowPulse 7s ease-in-out infinite' : 'none' }} />
      {animationsOn && [
        { top: '12%', width: 86, opacity: 0.16, animation: 'splashFlyAcross1 24s linear infinite 2s' },
        { top: '70%', width: 64, opacity: 0.22, animation: 'splashFlyAcross2 31s linear infinite 7s' },
      ].map((plane, i) => (
        <svg key={i} viewBox="0 0 80 36" fill="currentColor" style={{ position: 'absolute', top: plane.top, left: 0, width: plane.width, color: '#42c0e6', opacity: plane.opacity, animation: plane.animation, pointerEvents: 'none' }}>
          <path d="M76 18L4 2l6 14-6 2 6 14 72-14z" />
          <path d="M10 16l-4 8 20-4" opacity=".5" />
        </svg>
      ))}

      <div style={{ position:'relative', zIndex:2, textAlign:'center', display:'flex', flexDirection:'column', alignItems:'center', fontFamily:"'Geist', system-ui, sans-serif", width: 'min(680px, calc(100vw - 48px))' }}>

        <div style={{ position: 'relative', width: 98, height: 98, marginBottom: 28, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
          <div style={{ position: 'absolute', inset: -9, borderRadius: '50%', border: '1px solid rgba(66,192,230,0.22)' }} />
          <div style={{ position: 'absolute', inset: -9, borderRadius: '50%', borderTop: '2px solid rgba(66,192,230,0.7)', borderRight: '1px solid transparent', animation: animationsOn ? 'splashRingSpin 9s linear infinite' : 'none' }} />
          <div style={{ width: 80, height: 80, borderRadius: 24, background: 'linear-gradient(150deg,#0d6e87,#0a5266)', boxShadow: '0 14px 40px rgba(13,110,135,0.5)', display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#fff' }}>
            <Icons.Compass size={40} />
          </div>
        </div>

        <div style={{ fontSize:10.5, fontWeight:600, letterSpacing:'0.32em', color:'rgba(66,192,230,0.78)', marginBottom:18, textTransform: 'uppercase' }}>AI Travel Concierge</div>
        <h1 style={{ margin:'0 0 30px', fontFamily:"'Newsreader', Georgia, serif", fontSize:62, lineHeight: 0.95, fontWeight:600, letterSpacing:'-0.03em', color:'#f4f7fb' }}>marco</h1>
        <p style={{ margin:'0 0 76px', fontSize:28, color:'rgba(160,174,192,0.85)', fontWeight:600, lineHeight:1.5, maxWidth: 520 }}>
          Tell me where you dream of going.<br />I'll plan every mile of it.
        </p>

        {/* Auth buttons */}
        <div style={{ width:'min(680px, 100%)', display:'flex', flexDirection:'column', gap:22 }}>

          {/* Google SSO */}
          <div
            className="splash-google"
            onMouseEnter={() => setGoogleHover(true)}
            onMouseLeave={() => setGoogleHover(false)}
            style={{
              width: '100%', height: 50, borderRadius: 13,
              background: googleHover ? '#fff' : '#f1f5f9',
              position: 'relative',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              boxShadow: googleHover ? '0 12px 28px rgba(0,0,0,0.24)' : '0 8px 18px rgba(0,0,0,0.14)',
              transform: googleHover ? 'translateY(-1px)' : 'none',
              transition: 'all 0.18s ease',
              overflow: 'hidden',
              padding: 0,
            }}
          >
            <div style={{ pointerEvents: 'none', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 14, color: '#0b1020', fontSize: 16, fontWeight: 800, letterSpacing: '-0.01em' }}>
              <svg width="22" height="22" viewBox="0 0 48 48" aria-hidden="true">
                <path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3C33.7 32.7 29.2 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.9 1.2 8 3.1l5.7-5.7C34.1 6.1 29.3 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.4-.4-3.5z"/>
                <path fill="#FF3D00" d="m6.3 14.7 6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.9 1.2 8 3.1l5.7-5.7C34.1 6.1 29.3 4 24 4 16.2 4 9.5 8.5 6.3 14.7z"/>
                <path fill="#4CAF50" d="M24 44c5.1 0 9.8-1.9 13.3-5.1l-6.1-5.2C29.2 35.2 26.7 36 24 36c-5.2 0-9.6-3.3-11.3-7.9l-6.5 5C9.4 39.5 16.1 44 24 44z"/>
                <path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-.8 2.2-2.2 4.1-4.1 5.7l6.1 5.2C36.9 39.2 44 34 44 24c0-1.3-.1-2.4-.4-3.5z"/>
              </svg>
              <span>Continue with Google</span>
            </div>
            <div style={{ position: 'absolute', inset: 0, opacity: 0.001, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
              <GoogleLogin
                onSuccess={handleGoogleSuccess}
                onError={() => console.error('Google login failed')}
                theme="outline"
                size="large"
                text="continue_with"
                shape="pill"
                logo_alignment="center"
                width="680"
              />
            </div>
          </div>

          {/* Divider */}
          <div style={{ display:'flex', alignItems:'center', gap:24 }}>
            <div style={{ flex:1, height:1, background:'rgba(148,163,184,0.22)' }} />
            <span style={{ fontSize:14, fontWeight: 700, color:'rgba(148,163,184,0.55)' }}>or</span>
            <div style={{ flex:1, height:1, background:'rgba(148,163,184,0.22)' }} />
          </div>

          {/* Guest */}
          <button
            onClick={handleGuest}
            onMouseEnter={() => setGuestHover(true)}
            onMouseLeave={() => setGuestHover(false)}
            style={{
              width: '100%', height: 48, padding: '0 24px',
              background: guestHover ? 'rgba(255,255,255,0.07)' : 'transparent',
              border: `1px solid ${guestHover ? 'rgba(66,192,230,0.5)' : 'rgba(255,255,255,0.16)'}`,
              borderRadius: 13, cursor: 'pointer',
              fontFamily:"'Geist', system-ui, sans-serif", fontSize: 16, fontWeight: 700,
              color: guestHover ? '#fff' : '#cbd5e1',
              transition: 'all 0.2s ease',
              transform: guestHover ? 'translateY(-1px)' : 'none',
            }}
          >
            Continue as guest
          </button>
        </div>

        <p style={{ marginTop:36, fontSize:12, color:'rgba(100,116,139,0.76)', lineHeight:1.6 }}>
          By continuing you agree to our Terms of Service
        </p>
      </div>
    </div>
  );
}

const initialNodeState = { active: [], completed: [], isLoading: false };
function nodeReducer(state, action) {
  switch (action.type) {
    case 'START': return { active: [], completed: [], isLoading: true };
    case 'NODE': return { ...state, active: [action.node], completed: state.completed.includes(action.node) ? state.completed : [...state.completed, action.node] };
    case 'DONE': return { ...state, active: [], isLoading: false };
    case 'RESET': return initialNodeState;
    case 'SET_HITL': return { ...state, active: ['hitl_approval'], isLoading: true };
    default: return state;
  }
}

export default function App() {
  const [showSplash, setShowSplash]           = useState(true);
  const [currentUser, setCurrentUser]         = useState(null); // { type, sub, name, email, picture } or { type: 'guest' }
  const [activeSession, setActiveSession]     = useState(() => localStorage.getItem('activeSession') || crypto.randomUUID());
  const [sessions, setSessions]               = useState(() => { try { const saved = localStorage.getItem('allSessions'); return saved ? JSON.parse(saved) : []; } catch { return []; } });
  const [messages, setMessages]               = useState([]);
  const [hitlPending, setHitlPending]         = useState(false);
  const [graphPaused, setGraphPaused]         = useState(false);
  const [prompt, setPrompt]                   = useState('');
  const [feedback, setFeedback]               = useState('');
  const [showUpdateInput, setShowUpdateInput] = useState(false);
  const [cacheHitlResolved, setCacheHitlResolved] = useState(false);
  const [cacheHitPrompted, setCacheHitPrompted] = useState(false);
  const [nodeState, dispatchNode]             = useReducer(nodeReducer, initialNodeState);
  const [, setKpi]                            = useState({ cacheStatus: 'Cache Miss', cacheTtl: 'Live Feed' });
  const [criticData, setCriticData]           = useState(null);
  const [menuOpen, setMenuOpen]               = useState(false);
  const [sidebarOpen, setSidebarOpen]         = useState(true);
  const [userMenuOpen, setUserMenuOpen]       = useState(false);
  const userMenuRef                           = useRef(null);
  const [theme, setTheme]                     = useState('light');
  const [animationsOn, setAnimationsOn]       = useState(true);
  const [logsOpen, setLogsOpen]               = useState(false);
  const [logLines, setLogLines]               = useState([]);
  const logsEndRef                            = useRef(null);
  const logEsRef                              = useRef(null);
  const logReconnectRef                       = useRef(null);
  // Security scorecard — fetched once per session after auth, polled after each plan
  const [scorecard, setScorecard]             = useState(null);
  const [scorecardOpen, setScorecardOpen]     = useState(false);
  // Circuit breaker — surfaced from state field circuit_breaker_tripped
  const [circuitBreakerTripped, setCircuitBreakerTripped] = useState(false);
  // Per-turn security events — list of {type,key,detail,owasp} from /session state
  const [securityEvents, setSecurityEvents] = useState([]);
  // Web source indicator — true when live web APIs contributed to the plan
  const [usedWebSource, setUsedWebSource] = useState(false);
  // Context enrichment status — "completed", "skipped", etc.
  const [enrichmentStatus, setEnrichmentStatus] = useState('');
  const [hasStartedChat, setHasStartedChat]   = useState(false);
  const [agentState, setAgentState]           = useState({});
  const [activeCard, setActiveCard]           = useState(null);
  // True when the current turn was rejected by the security/validator layer —
  // suppresses the plan view (map, itinerary, cards) so a blocked prompt never
  // shows a map "finding locations" for a request we refused.
  const [planBlocked, setPlanBlocked]         = useState(false);
  const [editingSession, setEditingSession]   = useState(null);
  const [editValue, setEditValue]             = useState('');
  const [sessionNames, setSessionNames]       = useState(() => { try { const saved = localStorage.getItem('sessionNames'); return saved ? JSON.parse(saved) : {}; } catch { return {}; } });
  // Onboarding conversation state
  const [obStep, setObStep]     = useState(0);
  const [obData, setObData]     = useState({});
  const [obMessages, setObMessages] = useState([]);
  // Onboarding async-processing flag: ref (synchronous guard) + state (drives disabled UI)
  const [obPending, setObPending] = useState(false);
  // Date range state (Phase 4 — date picker replaces "how many days?")
  const [startMs, setStartMs] = useState(null);         // committed trip start (timestamp)
  const [endMs, setEndMs]     = useState(null);         // committed trip end
  const [draftStart, setDraftStart] = useState(null);   // calendar working selection
  const [draftEnd,   setDraftEnd]   = useState(null);
  const [calY, setCalY] = useState(() => new Date().getFullYear());
  const [calM, setCalM] = useState(() => new Date().getMonth());
  const [datePopover, setDatePopover] = useState(false);
  // Post-rejection destination correction (chat mode)
  const [lastObData, setLastObData] = useState(null);        // wizard data from last submitTripQuery
  const lastObDataRef = useRef(null);                        // sync ref so executeChat's closure is never stale
  const [showCityCorrection, setShowCityCorrection] = useState(false); // show correction chips after BLOCKED_CITY
  const [showNextTrip, setShowNextTrip] = useState(false);
  const [mapExpanded, setMapExpanded] = useState(false);
  // Trip canvas state
  const [panel, setPanel]             = useState('overview');
  const [selectedHotelIdx, setSelectedHotelIdx]   = useState(0);
  const [selectedFlightIdx, setSelectedFlightIdx] = useState(0);
  const [tourPlaying, setTourPlaying] = useState(false);
  const [activeDay, setActiveDay]     = useState(1);
  const [hoverStop, setHoverStop]     = useState(null);
  const [selectedStop, setSelectedStop] = useState(null);
  const [mappedStops, setMappedStops] = useState([]);   // stopIds the map actually pinned
  const handleMappedStops = useCallback((ids) => setMappedStops(ids), []);
  const [vw, setVw] = useState(() => window.innerWidth);
  const [mobileView, setMobileView] = useState('chat'); // 'chat' | 'trip'

  const abortRef  = useRef(null);
  const bottomRef = useRef(null);
  const tourRef   = useRef(null);
  const messagesScrollRef = useRef(null);
  const menuRef   = useRef(null);
  // Synchronous guard preventing double-fire during the async advanceOnboarding window
  const obPendingRef = useRef(false);
  const dark = theme === 'dark';
  const isMobile = vw < 820;
  // Issue #2 — only an admin (Google account in VITE_ADMIN_EMAILS) may open the
  // admin-only /logs/stream SSE. Guests/regular users skip it → no 403 spam.
  const isAdmin = currentUser?.type === 'google' &&
    ADMIN_EMAILS.includes((currentUser.email || '').toLowerCase());
  const sessionStorageKey = currentUser?.type === 'google' ? `allSessions_${currentUser.sub}` : 'allSessions';
  const sessionNamesKey   = currentUser?.type === 'google' ? `sessionNames_${currentUser.sub}` : 'sessionNames';
  const activeNodeKey = nodeState.active.join('|');

  const persistSessions = useCallback((nextSessions) => {
    try { localStorage.setItem(sessionStorageKey, JSON.stringify(nextSessions)); } catch { /* ignore storage failures */ }
  }, [sessionStorageKey]);

  const persistSessionNames = useCallback((nextNames) => {
    try { localStorage.setItem(sessionNamesKey, JSON.stringify(nextNames)); } catch { /* ignore storage failures */ }
  }, [sessionNamesKey]);

  useEffect(() => {
    if (currentUser?.type === 'google') {
      try { localStorage.setItem(`activeSession_${currentUser.sub}`, activeSession); } catch { /* ignore storage failures */ }
    } else {
      try { localStorage.setItem('activeSession', activeSession); } catch { /* ignore storage failures */ }
    }
  }, [activeSession, currentUser]);
  useEffect(() => { const h = e => { if (menuRef.current && !menuRef.current.contains(e.target)) setMenuOpen(false); }; document.addEventListener('mousedown', h); return () => document.removeEventListener('mousedown', h); }, []);
  useEffect(() => { const h = e => { if (userMenuRef.current && !userMenuRef.current.contains(e.target)) setUserMenuOpen(false); }; document.addEventListener('mousedown', h); return () => document.removeEventListener('mousedown', h); }, []);
  useEffect(() => {
    const frame = requestAnimationFrame(() => {
      const el = messagesScrollRef.current;
      if (el) el.scrollTo({ top: el.scrollHeight, behavior: 'smooth' });
    });
    return () => cancelAnimationFrame(frame);
  }, [
    messages.length,
    obMessages.length,
    activeNodeKey,
    nodeState.completed.length,
    nodeState.isLoading,
    hitlPending,
    showUpdateInput,
    showNextTrip,
    agentState.final_plan,
  ]);

  // ── Live log SSE connection (auto-reconnects on drop) ───────────────────
  // Issue #2: /logs/stream is admin-only (require_admin). Only open the
  // EventSource for an admin — otherwise the connection 403s and the auto-reconnect
  // below would retry forever, spamming the console. Non-admins get no stream.
  useEffect(() => {
    if (!isAdmin) return undefined;
    const connect = () => {
      const es = new EventSource(`${BASE_URL}/logs/stream`, { withCredentials: true });
      logEsRef.current = es;
      es.onmessage = (e) => {
        try {
          const line = JSON.parse(e.data);
          setLogLines(prev => {
            const next = [...prev, line];
            return next.length > 500 ? next.slice(-500) : next;
          });
        } catch { /* ignore malformed log lines */ }
      };
      es.onerror = () => {
        es.close();
        logEsRef.current = null;
        logReconnectRef.current = setTimeout(connect, 3000);
      };
    };
    connect();
    return () => {
      clearTimeout(logReconnectRef.current);
      logEsRef.current?.close();
      logEsRef.current = null;
    };
  }, [isAdmin]);

  useEffect(() => {
    if (logsOpen) logsEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logLines, logsOpen]);

  useEffect(() => {
    const handler = () => setVw(window.innerWidth);
    window.addEventListener('resize', handler);
    return () => window.removeEventListener('resize', handler);
  }, []);

  const fetchState = useCallback(async (sid) => {
    try {
      const r = await fetch(`${BASE_URL}/session/${sid}/state`, { credentials: 'include' });
      if (!r.ok) return;
      const data = await r.json();
      const vals = data.values || {};

      vals._next = data.next || [];
      setAgentState(vals);

      const msgs = (vals.messages || []).map(m => {
        const content = m.content ?? m.kwargs?.content ?? String(m);
        const role = (m.type === 'human' || String(m.id || '').includes('Human')) ? 'user' : 'assistant';
        return { role, content: String(content) };
      }).filter(m => m.content.trim());

      setMessages(msgs);

      const isCacheHit = vals.cache_status && vals.cache_status.toLowerCase() === 'hit';
      const hasPlanResult = vals.planner_task_results && Object.values(vals.planner_task_results).some(v => v !== null && v !== undefined);

      if (msgs.length > 0 || hasPlanResult || vals.final_plan || vals.planner_structured_results || isCacheHit) {
        setHasStartedChat(true);
      } else {
        setHasStartedChat(false);
      }

      // Security/validator verdict for the current turn. Anything other than
      // "approved" (e.g. prompt_injection, blocked_scope) means the request was
      // rejected — suppress the plan/map UI for it.
      const vstatus = String(vals.validation_status || '').toLowerCase();
      setPlanBlocked(vstatus !== '' && vstatus !== 'approved');

      setKpi({ cacheStatus: vals.cache_status || 'Cache Miss', cacheTtl: vals.cache_ttl || 'Live Feed' });
      const cd = vals.critique_result || null;
      setCriticData(cd?.score != null ? cd : null);
      // Circuit breaker (LLM10) — show banner when plan was partial
      setCircuitBreakerTripped(!!vals.circuit_breaker_tripped);
      // Per-turn security events from WebSupervisor / preferences memory agent
      if (Array.isArray(vals.security_events) && vals.security_events.length > 0) {
        setSecurityEvents(vals.security_events);
      }
      // Live-web source badge
      setUsedWebSource(!!vals.used_web_source);
      // Context enrichment status
      setEnrichmentStatus(vals.context_enrichment_status || '');
      // Refresh scorecard counters after each state fetch
      fetch(`${BASE_URL}/api/scorecard`, { credentials: 'include' })
        .then(r => r.ok ? r.json() : null)
        .then(d => { if (d) setScorecard(d); })
        .catch(() => {});

      const isGraphPaused = vals._next.length > 0;
      setGraphPaused(isGraphPaused);
      const hasHitlIndication = vals.awaiting_hitl_decision ||
                                vals.awaiting_user_clarification ||
                                (vals.critique_result && !vals.planner_status?.includes('completed'));

      let isCacheHandled = false;
      try {
        const resolved = JSON.parse(localStorage.getItem('resolvedSessions') || '[]');
        if (resolved.includes(sid)) isCacheHandled = true;
      } catch { /* ignore malformed local storage */ }

      const cacheHitAwaiting = isCacheHit && !isGraphPaused && !cacheHitlResolved && !isCacheHandled;
      setHitlPending((isGraphPaused && hasHitlIndication) || cacheHitAwaiting);
    } catch (err) { console.error("Error fetching state:", err); }
  }, [cacheHitlResolved]);

  useEffect(() => {
    if (!activeSession) return undefined;
    const id = window.setTimeout(() => fetchState(activeSession), 0);
    return () => window.clearTimeout(id);
  }, [activeSession, fetchState]);

  const handleNewPlan = ({ preserveCurrent = true } = {}) => {
    const newId = crypto.randomUUID();
    setSessions(prev => {
      const keptActive = preserveCurrent && activeSession ? [activeSession] : [];
      const updated = [...new Set([...keptActive, ...prev, newId])];
      persistSessions(updated);
      return updated;
    });
    setActiveSession(newId);
    setMessages([]);
    setFeedback(''); setPrompt(''); setHasStartedChat(false); setShowUpdateInput(false); setCacheHitlResolved(false); setCacheHitPrompted(false); setGraphPaused(false); setPlanBlocked(false);
    setAgentState({}); setActiveCard(null); setMapExpanded(false); setCircuitBreakerTripped(false);
    setSecurityEvents([]); setUsedWebSource(false); setEnrichmentStatus('');
    setPanel('overview'); setActiveDay(1); setHoverStop(null); setSelectedStop(null); setSelectedFlightIdx(0); setSelectedHotelIdx(0);
    setObStep(0); setObData({});
    setObMessages([{ role: 'assistant', content: ONBOARDING_STEPS[0].question, chips: resolveChips(ONBOARDING_STEPS[0]) }]);
    setShowNextTrip(false);
    setStartMs(null); setEndMs(null); setDraftStart(null); setDraftEnd(null);
    setCalY(new Date().getFullYear()); setCalM(new Date().getMonth());
    setDatePopover(false);
  };

  const handleDelete = async (sid, e) => {
    e.stopPropagation();
    const prevSessions = sessions;
    const optimistic = sessions.filter(s => s !== sid);
    setSessions(optimistic);
    persistSessions(optimistic);
    try {
      const res = await fetch(`${BASE_URL}/session/${sid}`, { method: 'DELETE', credentials: 'include' });
      // 404 = already gone; 403 = not owned (e.g. stale guest session from a
      // previous browser tab/cookie) — both are acceptable: the session is
      // inaccessible to this user either way, so keep it removed locally.
      // Only roll back on genuine server errors (5xx) or unexpected failures.
      if (!res.ok && res.status !== 404 && res.status !== 403) throw new Error(`HTTP ${res.status}`);
      if (sid === activeSession) handleNewPlan({ preserveCurrent: false });
    } catch {
      setSessions(prevSessions);
      persistSessions(prevSessions);
      showToast('Could not delete that trip — restored it.');
    }
  };

  const handleStartEdit = (sid, e) => { e.stopPropagation(); setEditingSession(sid); setEditValue(sessionNames[sid] || sid.substring(0, 8) + '…'); };

  const handleSaveEdit = async (sid) => {
    setEditingSession(null);
    if (!editValue.trim()) return;
    const finalName = editValue.trim();
    // Optimistic: apply the new name immediately, capture the old one for rollback.
    const prevName = sessionNames[sid];
    const optimistic = { ...sessionNames, [sid]: finalName };
    setSessionNames(optimistic);
    persistSessionNames(optimistic);
    try {
      const res = await fetch(`${BASE_URL}/session/${sid}`, { method: 'PATCH', credentials: 'include', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: finalName }) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
    } catch {
      // Rollback — revert to the previous display name.
      setSessionNames(prev => {
        const reverted = { ...prev };
        if (prevName === undefined) delete reverted[sid]; else reverted[sid] = prevName;
        persistSessionNames(reverted);
        return reverted;
      });
      showToast('Rename failed — reverted.');
    }
  };

  const handleReset = async () => {
    if (!window.confirm('Are you sure you want to clear your local trips?')) return;
    for (const sid of sessions) {
      try { await fetch(`${BASE_URL}/session/${sid}`, { method: 'DELETE', credentials: 'include' }); } catch { /* ignore network failures */ }
    }
    setSessions([]);
    localStorage.removeItem(sessionStorageKey);
    localStorage.removeItem(sessionNamesKey);
    setMenuOpen(false);
    handleNewPlan({ preserveCurrent: false });
  };

  const handleRefresh = () => { fetchState(activeSession); setMenuOpen(false); };

  const handlePrint = (e) => {
    e.stopPropagation();
    setMenuOpen(false);
    setTimeout(() => {
        window.print();
    }, 250);
  };

  const executeChat = async (userContent) => {
    // Final frontend guard before any network call — catches anything that
    // slipped past upstream guards (e.g. programmatically constructed strings).
    const blocked = guardMessage(userContent);
    if (blocked) {
      setPlanBlocked(true);   // hide any (stale) plan/map for a rejected prompt
      setMessages(prev => [
        ...prev,
        { role: 'user', content: userContent },
        { role: 'assistant', content: blocked },
      ]);
      return;
    }
    setPlanBlocked(false);    // clean prompt — allow the plan/map view again
    setPrompt('');
    setMessages(prev => [...prev, { role: 'user', content: userContent }]);
    setHasStartedChat(true);
    dispatchNode({ type: 'START' });
    // Auto-name session from first direct message if it has no name yet
    setSessionNames(prev => {
      if (prev[activeSession]) return prev;
      const words = userContent.trim().split(/\s+/).slice(0, 5).join(' ');
      const label = words.length > 30 ? words.slice(0, 30) + '…' : words;
      const updated = { ...prev, [activeSession]: label };
      persistSessionNames(updated);
      return updated;
    });
    setCriticData(null);
    setShowUpdateInput(false);
    setCacheHitlResolved(false);
    setCacheHitPrompted(false);

    const controller = new AbortController(); abortRef.current = controller;
    try {
      // Vector 4: attach the Turnstile token so the backend can verify it (no-op
      // when TURNSTILE_SECRET/site key is unset). SSE uses a GET, so it rides as a query param.
      const captchaParam = captchaToken ? `&captcha=${encodeURIComponent(captchaToken)}` : '';
      const res = await fetch(`${BASE_URL}/chat/stream/${activeSession}?message=${encodeURIComponent(userContent)}${captchaParam}`, { signal: controller.signal, credentials: 'include' });
      if (!res.ok) {
        // Translate backend HTTP errors into friendly inline messages + a toast.
        if (res.status === 422) {
          // Pydantic validation failure (Vector 2) — malformed/oversized payload.
          showToast('Invalid input. Please check your message.');
          let detail = 'Your message could not be sent — please check the format and try again.';
          try { const body = await res.json(); detail = body?.detail?.[0]?.msg || detail; } catch { /* ignore */ }
          setMessages(prev => [...prev, { role: 'assistant', content: `Input rejected: ${detail}` }]);
          dispatchNode({ type: 'DONE' }); return;
        }
        if (res.status === 429) {
          // slowapi rate limit / captcha (Vector 4) — too many budget-spending calls.
          showToast('Rate limit exceeded. Please wait a moment.');
          setMessages(prev => [...prev, { role: 'assistant', content: "You're sending messages too quickly. Please wait a moment and try again." }]);
          dispatchNode({ type: 'DONE' }); return;
        }
        if (res.status === 401 || res.status === 403) {
          setMessages(prev => [...prev, { role: 'assistant', content: 'Session expired — please refresh the page and sign in again.' }]);
          dispatchNode({ type: 'DONE' }); return;
        }
        throw new Error(`HTTP ${res.status}`);
      }
      const reader = res.body.getReader(); const decoder = new TextDecoder(); let buffer = '';
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true }); const lines = buffer.split('\n'); buffer = lines.pop();
        for (const line of lines) {
          if (!line.startsWith('data:')) continue;
          try {
            const ev = JSON.parse(line.slice(5).trim());
            if (ev.type === 'node') dispatchNode({ type: 'NODE', node: ev.node });
            else if (ev.type === 'done') {
              if (ev.reply) {
                setMessages(prev => [...prev, { role: 'assistant', content: ev.reply }]);
                // When the backend rejects due to unsupported destination, surface
                // an inline city-correction prompt so the user doesn't need to retype.
                if (BLOCKED_CITY_RE.test(ev.reply) && lastObDataRef.current) {
                  setShowCityCorrection(true);
                } else {
                  setShowCityCorrection(false);
                }
              }
              if (ev.cache_matched_query && !cacheHitPrompted) {
                const promptText = ev.query && ev.query !== ev.cache_matched_query
                  ? `Cache hit detected. Original request: "${ev.query}". Matched query: "${ev.cache_matched_query}". Please approve, update, or cancel this plan.`
                  : `Cache hit detected for the matched query: "${ev.cache_matched_query}". Please approve, update, or cancel this plan.`;
                setMessages(prev => [...prev, { role: 'assistant', content: promptText }]);
                setCacheHitPrompted(true);
              }
              dispatchNode({ type: 'DONE' });
              setTimeout(() => fetchState(activeSession), 300);
            } else if (ev.type === 'error') {
              setMessages(prev => [...prev, { role: 'assistant', content: `Error: ${ev.reply}` }]);
              dispatchNode({ type: 'DONE' });
            }
          } catch { /* ignore malformed stream event */ }
        }
      }
    } catch (err) {
      if (err.name !== 'AbortError') setMessages(prev => [...prev, { role: 'assistant', content: 'Connection lost. Please try again.' }]);
      dispatchNode({ type: 'DONE' });
    }
  }

  // Vector 4: Cloudflare Turnstile token, set by the widget below; sent on the chat request.
  const [captchaToken, setCaptchaToken] = useState(null);

  // ── Toast (Epic 3 — optimistic-UI rollback feedback) ──────────────────────
  const [toast, setToast] = useState(null);   // { kind: 'error'|'info', msg }
  const toastTimer = useRef(null);
  const showToast = useCallback((msg, kind = 'error') => {
    setToast({ msg, kind });
    if (toastTimer.current) clearTimeout(toastTimer.current);
    toastTimer.current = setTimeout(() => setToast(null), 3500);
  }, [setToast]);

  const handleSend = e => {
    if (e) e.preventDefault();
    if (!prompt.trim() || nodeState.isLoading || graphPaused) return;
    const text = prompt.trim();

    // Post-rejection correction: if a BLOCKED_CITY prompt is showing and the
    // user types a destination (free-text), extract it and rebuild the query.
    // We assemble the clean query ourselves so the user's raw text is never sent
    // to the backend — full security guardrails remain intact.
    if (showCityCorrection && lastObData) {
      const extracted = extractTripInfo(text);
      const newDest = extracted.destination;
      const supported = Object.values(_DEST_ALIAS_MAP);
      if (newDest && supported.includes(newDest)) {
        const depCode = (lastObData.departure || '').match(/^([A-Z]{3})/)?.[1];
        const depCity = depCode ? PICKER_CITIES.find(c => c.code === depCode) : null;
        const depConflicts = depCity && depCity.city.toLowerCase() === newDest.toLowerCase();
        const newObData = {
          ...lastObData,
          destination: newDest,
          ...(depConflicts ? { departure: null } : {}),
        };
        setShowCityCorrection(false);
        setPrompt('');
        setMessages(prev => [...prev, { role: 'user', content: text }]);
        submitTripQuery(newObData);
        return;
      }
      // Not a recognisable destination — fall through to normal send (will likely
      // be blocked again; the user can use the chips for a reliable correction).
    }

    // Frontend security guard — mirrors validator.py; backend will re-validate.
    const blocked = guardMessage(text);
    if (blocked) {
      setPlanBlocked(true);   // hide any (stale) plan/map for a rejected prompt
      setMessages(prev => [
        ...prev,
        { role: 'user', content: text },
        { role: 'assistant', content: blocked },
      ]);
      setPrompt('');
      return;
    }
    setShowCityCorrection(false);
    executeChat(text);
  };

  const handleHitl = async action => {
    const isPaused = agentState?._next?.length > 0;
    const isCacheHit = agentState?.cache_status?.toLowerCase() === 'hit';

    if (!isPaused && isCacheHit) {
        setCacheHitlResolved(true);
        setHitlPending(false);
        setShowUpdateInput(false);

        try {
          const resolved = JSON.parse(localStorage.getItem('resolvedSessions') || '[]');
          if (!resolved.includes(activeSession)) {
            localStorage.setItem('resolvedSessions', JSON.stringify([...resolved, activeSession]));
          }
        } catch { /* ignore malformed local storage */ }

        if (action === 'approve') {
            setMessages(prev => [...prev, { role: 'assistant', content: 'Plan successfully approved from cache. Have a wonderful trip.' }]);
        } else if (action === 'reject') {
            setCacheHitPrompted(false);
            const feedbackText = feedback.trim();
            const blockedFb = feedbackText ? guardMessage(feedbackText) : null;
            if (blockedFb) {
              setPlanBlocked(true);   // hide the map/plan for a rejected HITL update
              setMessages(prev => [...prev, { role: 'assistant', content: blockedFb }]);
              setFeedback('');
              return;
            }
            executeChat(`Please update my plan based on this feedback: ${feedbackText}`);
            setFeedback('');
        } else if (action === 'cancel') {
            setMessages(prev => [...prev, { role: 'assistant', content: 'Plan review cancelled.' }]);
        }
        return;
    }

    // Guard feedback text before it reaches the backend HITL resume endpoint.
    if (action === 'reject' && feedback.trim()) {
      const blockedFb = guardMessage(feedback.trim());
      if (blockedFb) {
        setPlanBlocked(true);   // hide the map/plan for a rejected HITL update
        setMessages(prev => [...prev, { role: 'assistant', content: blockedFb }]);
        setFeedback('');
        setShowUpdateInput(false);
        return;
      }

    }

    // Optimistic: hide the review card the instant the user decides, so the UI
    // never feels like it's hanging on the resume round-trip. Roll back if it fails.
    setHitlPending(false);
    setShowUpdateInput(false);
    dispatchNode({ type: 'SET_HITL' });
    // hitl_approval_node expects decision values "approved"|"edit"|"cancelled",
    // not the UI's "approve"/"reject"/"cancel" action names.
    const decisionMap = { approve: 'approved', reject: 'edit', cancel: 'cancelled' };
    try {
      const res = await fetch(`${BASE_URL}/session/${activeSession}/resume`, { method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action: decisionMap[action] || action, feedback }) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (data.reply) setMessages(prev => [...prev, { role: 'assistant', content: data.reply }]);
      setHitlPending(data.hitl || false); setFeedback('');
    } catch {
      // Rollback — bring the review card back so the user can retry the decision.
      setHitlPending(true);
      showToast('That action didn’t go through — please try again.');
    }
    finally {
      dispatchNode({ type: 'DONE' });
      fetchState(activeSession);
    }
  };

  // Reset onboarding when switching sessions
  useEffect(() => {
    const id = window.setTimeout(() => {
      setObStep(0);
      setObData({});
      setObMessages([{
        role: 'assistant',
        content: ONBOARDING_STEPS[0].question,
        chips: resolveChips(ONBOARDING_STEPS[0]),
      }]);
      setPrompt('');
      setShowNextTrip(false);
      setStartMs(null); setEndMs(null); setDraftStart(null); setDraftEnd(null);
      setCalY(new Date().getFullYear()); setCalM(new Date().getMonth());
      setDatePopover(false);
    }, 0);
    return () => window.clearTimeout(id);
  }, [activeSession]);

  // Show "another trip?" after plan is fully delivered and user is idle
  const prevLoadingRef = useRef(false);
  useEffect(() => {
    const planDone = hasUsableFinalPlan(agentState.final_plan) && !nodeState.isLoading && !hitlPending && hasStartedChat;
    const wasLoading = prevLoadingRef.current;
    if (wasLoading && !nodeState.isLoading && planDone) {
      const t = setTimeout(() => setShowNextTrip(true), 1200);
      return () => clearTimeout(t);
    }
    prevLoadingRef.current = nodeState.isLoading;
  }, [nodeState.isLoading, agentState.final_plan, hitlPending, hasStartedChat]);

  // Assembles a structured trip query from sanitized wizard data and fires it.
  // Extracted here so both the smart-extraction path (destination step) and the
  // normal last-step path can share the same assembly logic.
  const submitTripQuery = (safeData) => {
    lastObDataRef.current = safeData;  // sync: available immediately in executeChat closure
    setLastObData(safeData);           // async: drives the correction chips render
    setShowCityCorrection(false);
    setObStep(ONBOARDING_STEPS.length);
    const dest = (safeData.destination || '').split('(')[0].trim();

    // Derive a short summary for the session label.
    // dates field: "Jun 15 – Jun 22 · 7 nights" → extract "7 nights"; or legacy duration
    const _datesVal = safeData.dates;
    const _isFlexible = !_datesVal || _datesVal === "I'm flexible";
    const _nightsSuffix = (() => {
      if (_isFlexible) return safeData.duration || '';
      const m = (_datesVal || '').match(/·\s*(.+)$/);
      return m ? m[1].trim() : (_datesVal || '');
    })();
    const sessionLabel = `${dest}${_nightsSuffix ? ` · ${_nightsSuffix}` : ''}`;
    setSessionNames(prev => {
      const updated = { ...prev, [activeSession]: sessionLabel };
      persistSessionNames(updated);
      return updated;
    });

    // Sync startMs/endMs from safeData if they were passed in (re-plan flow)
    if (safeData.startMs) setStartMs(safeData.startMs);
    if (safeData.endMs)   setEndMs(safeData.endMs);

    const airport = (safeData.departure || '').match(/^([A-Z]{3})/)?.[1] || (safeData.departure || '').split('(')[0].trim();
    // Safety guard: never include departure when it resolves to the same city as destination.
    const depCity = airport ? PICKER_CITIES.find(c => c.code === airport.toUpperCase()) : null;
    const depIsDest = depCity && depCity.city.toLowerCase() === dest.toLowerCase();
    const travelerCount = parseTravelerCount((safeData.travelers || '').trim());
    const prefs = (safeData.preferences || '').includes('Skip') ? '' : (safeData.preferences || '').trim();
    const budget = (safeData.budget || '').replace('Flexible', '').trim();
    const passport = (safeData.passport || '').trim();
    const parts = [`Plan a trip to ${dest}`];

    // Include date range or duration (whichever is available)
    if (!_isFlexible && _datesVal) {
      // "Jun 15 – Jun 22 · 7 nights" → tell backend the specific travel dates
      const [rangePart] = _datesVal.split('·');
      parts.push(`traveling ${rangePart.trim()}`);
    } else if (safeData.duration) {
      parts.push(`for ${safeData.duration}`);
    }

    if (airport && !depIsDest) parts.push(`from ${airport}`);
    if (passport) parts.push(`travelling on a ${passport} passport`);
    if (travelerCount) parts.push(`for ${travelerCount} travelers`);
    if (budget) parts.push(`with a budget of ${budget}`);
    if (prefs) parts.push(`Preferences: ${prefs}`);
    executeChat(parts.join(', ') + '.');
  };

  // ── Calendar handlers (shared by onboarding inline cal + canvas date popover) ──
  const handleCalPickDay = (dayMs) => {
    if (!draftStart || (draftStart && draftEnd)) {
      // Start a fresh selection
      setDraftStart(dayMs);
      setDraftEnd(null);
    } else {
      // Have start, setting end — clamp to MAX_NIGHTS
      const maxEnd = draftStart + MAX_NIGHTS * 86400000;
      setDraftEnd(Math.min(dayMs, maxEnd));
    }
  };
  const handleCalPrevMonth = () => {
    const now = new Date(); const ty = now.getFullYear(), tm = now.getMonth();
    if (calY * 12 + calM <= ty * 12 + tm) return; // blocked at current month
    if (calM === 0) { setCalM(11); setCalY(y => y - 1); } else { setCalM(m => m - 1); }
  };
  const handleCalNextMonth = () => {
    if (calM === 11) { setCalM(0); setCalY(y => y + 1); } else { setCalM(m => m + 1); }
  };
  // Commit calendar selection → advance onboarding dates step
  const handleObCalConfirm = () => {
    if (!draftStart || !draftEnd) return;
    const dateStr = fmtDateRange(draftStart, draftEnd);
    setStartMs(draftStart);
    setEndMs(draftEnd);
    advanceOnboarding(dateStr, { trusted: true });
  };

  // `trusted` = the answer came from a preset chip/button (a value WE control),
  // not free-typed text. Trusted values skip client + /api/validate validation
  // (they can't carry an injection, and the always-LLM /api/validate call is
  // expensive). Typed answers (trusted=false) still run the full validation.
  // Either way the FINAL assembled query goes through executeChat → the backend
  // graph `validator` node, so nothing reaches the planner unvalidated.
  const advanceOnboarding = async (answer, { trusted = false } = {}) => {
    // Synchronous re-entrancy guard: advanceOnboarding is async (it awaits LLM
    // extraction + backend validation, ~200-500 ms). Without this guard, rapid
    // Enter presses or double-clicks fire multiple concurrent calls.
    if (obPendingRef.current) return;
    obPendingRef.current = true;
    setObPending(true);
    setPrompt('');  // clear input immediately so the field looks responsive

    try {
      const step = ONBOARDING_STEPS[obStep];

      // Kick off LLM extraction immediately (in parallel with validation) for any
      // free-typed answer longer than a single word.  Chip answers (trusted=true)
      // are already clean values — no need to run the LLM on them.
      // By the time validation resolves (~200 ms), extraction is usually done too.
      const llmExtractionPromise = (!trusted && answer.trim().split(/\s+/).length > 1)
        ? fetch(`${BASE_URL}/api/extract-trip`, {
            method: 'POST',
            credentials: 'include',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text: answer }),
          }).then(r => r.ok ? r.json() : {}).catch(() => ({}))
        : Promise.resolve({});

      if (!trusted) {
        // Stage 1 — fast frontend guard (no network).
        const frontendBlock = guardMessage(answer);
        if (frontendBlock) {
          const q = typeof step.question === 'function' ? step.question(obData) : step.question;
          setObMessages(prev => [...prev,
            { role: 'user', content: answer },
            { role: 'assistant', content: frontendBlock },
            { role: 'assistant', content: q, chips: resolveChips(step, obData) },
          ]);
          return;
        }
        // Stage 2 — backend validator (full pipeline: regex → vector → Groq LLM).
        try {
          const vRes = await fetch(`${BASE_URL}/api/validate`, {
            method: 'POST',
            credentials: 'include',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text: answer }),
          });
          if (vRes.ok) {
            const vData = await vRes.json();
            if (!vData.approved) {
              const q = typeof step.question === 'function' ? step.question(obData) : step.question;
              setObMessages(prev => [...prev,
                { role: 'user', content: answer },
                { role: 'assistant', content: vData.rejection_message || GUARD_INJECTION_MSG },
                { role: 'assistant', content: q, chips: resolveChips(step, obData) },
              ]);
              return;
            }
          }
        } catch { /* validator unreachable — fail open, graph will re-validate */ }
      }

      // Await LLM extraction (likely already done since validation ran in parallel).
      // Merge: LLM fields win; regex fills any gaps the LLM missed.
      const llmFields = await llmExtractionPromise;
      const mergeWithLLM = (regexResult) => ({ ...regexResult, ...llmFields });

      // ── Destination step: smart extraction ─────────────────────────────────────
      if (step.key === 'destination') {
        const extracted = mergeWithLLM(extractTripInfo(answer));

        if (extracted._unsupported) {
          const q = typeof step.question === 'function' ? step.question(obData) : step.question;
          setObMessages(prev => [...prev,
            { role: 'user', content: answer },
            { role: 'assistant', content: `Sorry, I don't currently support trips to ${extracted._unsupported}. Try Paris, London, Tokyo, New York, Berlin, or Tel Aviv.` },
            { role: 'assistant', content: q, chips: resolveChips(step, obData) },
          ]);
          return;
        }

        if (!extracted.destination) {
          // No recognized supported city — fall back: send verbatim if it reads like
          // a complete query, otherwise accept the raw text as the destination value.
          if (looksLikeFullQuery(answer)) {
            const cityMatch = answer.match(/\b(Paris|London|Tokyo|New York|Berlin|Tel Aviv)\b/i);
            setObMessages(prev => [...prev,
              { role: 'user', content: answer },
              { role: 'assistant', content: 'Got it — planning your trip now...' },
            ]);
            setObStep(ONBOARDING_STEPS.length);
            if (cityMatch) {
              setSessionNames(prev => {
                const updated = { ...prev, [activeSession]: cityMatch[0] };
                persistSessionNames(updated);
                return updated;
              });
            }
            executeChat(answer.trim());
            return;
          }
          extracted.destination = answer.trim();
        }

        // Merge extracted fields into obData and sanitize everything.
        const rawEnriched = { ...obData, ...extracted };
        delete rawEnriched._unsupported;
        const enrichedData = Object.fromEntries(
          Object.entries(rawEnriched).map(([k, v]) => {
            if (typeof v !== 'string') return [k, v];
            if (isInjectionAttempt(v)) return [k, '[invalid]'];
            return [k, v.length > 60 ? v.slice(0, 57) + '...' : v];
          })
        );
        setObData(enrichedData);

        // Brief summary of extra fields found (shown before the next question).
        const extraFields = Object.entries(extracted)
          .filter(([k]) => k !== 'destination' && !k.startsWith('_'))
          .map(([, v]) => v);

        // Find first wizard step that still needs an answer.
        let nextStepIdx = 1;
        while (nextStepIdx < ONBOARDING_STEPS.length && enrichedData[ONBOARDING_STEPS[nextStepIdx].key]) {
          nextStepIdx++;
        }

        const userMsg = { role: 'user', content: answer };
        if (nextStepIdx >= ONBOARDING_STEPS.length) {
          setObMessages(prev => [...prev, userMsg, { role: 'assistant', content: 'Perfect — planning your trip now...' }]);
          submitTripQuery(enrichedData);
        } else {
          const nextStep = ONBOARDING_STEPS[nextStepIdx];
          const q = typeof nextStep.question === 'function' ? nextStep.question(enrichedData) : nextStep.question;
          const ack = extraFields.length > 0
            ? `**${enrichedData.destination}** · ${extraFields.join(' · ')} — noted!`
            : null;
          const msgs = [userMsg];
          if (ack) msgs.push({ role: 'assistant', content: ack });
          msgs.push({ role: 'assistant', content: q, chips: resolveChips(nextStep, enrichedData), ...(nextStep.cal && { cal: true }) });
          setObMessages(prev => [...prev, ...msgs]);
          setObStep(nextStepIdx);
        }
        return;
      }

      // ── Non-destination steps ───────────────────────────────────────────────────
      // Merge LLM fields with regex (regex still handles the per-step normalisation
      // and the departure/destination conflict check with the known destination).
      const stepExtracted = mergeWithLLM(extractTripInfo(answer, obData.destination));

      // Step-specific normalization for plain typed values that don't need a
      // keyword prefix (e.g. "London" on the departure step, "2" on travelers).
      if (step.key === 'departure' && !stepExtracted.departure) {
        const norm = answer.trim().toLowerCase().replace(/\s+/g, ' ');
        const destLower = (obData.destination || '').toLowerCase();
        const found = PICKER_CITIES.find(c =>
          (norm === c.city.toLowerCase() || norm === c.code.toLowerCase() || norm.startsWith(c.city.toLowerCase())) &&
          c.city.toLowerCase() !== destLower
        );
        if (found) stepExtracted.departure = `${found.code} (${found.city})`;
      }
      if (step.key === 'passport' && !stepExtracted.passport) {
        const norm = answer.trim().toLowerCase();
        const SHORT = { us: 'American', usa: 'American', uk: 'British', gb: 'British',
                        il: 'Israeli', de: 'German', fr: 'French' };
        if (SHORT[norm]) stepExtracted.passport = SHORT[norm];
      }
      if (step.key === 'travelers' && !stepExtracted.travelers) {
        const n = parseInt(answer.trim());
        if (!isNaN(n) && n >= 1 && n <= 20) {
          stepExtracted.travelers = n === 1 ? 'Solo (1)' : n === 2 ? 'Couple (2)' : `${n} people`;
        }
      }
      if (step.key === 'dates' && !stepExtracted.dates) {
        // Accept the answer directly: either "I'm flexible" (chip) or a calendar-confirmed
        // date string like "Jun 15 – Jun 22 · 7 nights". Raw typed text (e.g. "5 days") is
        // accepted as-is so the backend LLM can parse it. Mid-wizard corrections (detected
        // by the corrections block above) are NOT blocked here because extractTripInfo never
        // returns a `dates` field, so stepExtracted.dates stays null — corrections can fire
        // normally if the LLM detected a change to another field.
        if (trusted || !/change|update|switch|make it|actually/i.test(answer)) {
          stepExtracted.dates = answer.trim() || "I'm flexible";
        }
      }
      if (step.key === 'budget' && !stepExtracted.budget) {
        const n = parseInt(answer.trim().replace(/[,\s$]/g, ''));
        if (!isNaN(n) && n >= 100 && n <= 200000) stepExtracted.budget = `$${n.toLocaleString()}`;
      }

      // ── Mid-flow corrections (LLM-confirmed only) ──────────────────────────────
      // The LLM extraction (running in parallel) understands free-text like
      // "wait, change destination to New York" or "actually make it 7 days".
      // We only trust LLM-confirmed values for corrections to avoid regex false-
      // positives (e.g. "fly from Paris" speculatively extracting destination=Paris).
      const corrections = Object.entries(stepExtracted).filter(([k, v]) =>
        k !== step.key &&
        !k.startsWith('_') &&
        v &&
        obData[k] &&
        String(v).toLowerCase() !== String(obData[k]).toLowerCase() &&
        llmFields[k] !== undefined  // LLM must have explicitly confirmed this field
      );

      if (!stepExtracted[step.key] && corrections.length > 0) {
        if (corrections.find(([k]) => k === 'destination') && stepExtracted._unsupported) {
          const q = typeof step.question === 'function' ? step.question(obData) : step.question;
          setObMessages(prev => [...prev,
            { role: 'user', content: answer },
            { role: 'assistant', content: `Sorry, I don't support ${stepExtracted._unsupported} yet. Supported: Paris, London, Tokyo, New York, Berlin, Tel Aviv.` },
            { role: 'assistant', content: q, chips: resolveChips(step, obData) },
          ]);
          return;
        }

        const corrMap = Object.fromEntries(corrections);
        let corrData = { ...obData, ...corrMap };

        // Destination change: clear departure when it would now match the NEW destination
        // (e.g. departure=LHR, user changes destination to London → must re-pick departure).
        // Keep a departure that was valid all along (e.g. TLV → Paris stays valid).
        if (corrMap.destination) {
          const newDestLower = corrMap.destination.toLowerCase();
          const depCode = (corrData.departure || '').match(/^([A-Z]{3})/)?.[1];
          const depCityMatch = depCode ? PICKER_CITIES.find(c => c.code === depCode) : null;
          if (depCityMatch && depCityMatch.city.toLowerCase() === newDestLower) {
            delete corrData.departure;
          }
        }
        setObData(corrData);

        // Find first unanswered step, never jump past where we already are
        let corrNextIdx = 1;
        while (corrNextIdx < ONBOARDING_STEPS.length && corrData[ONBOARDING_STEPS[corrNextIdx].key]) {
          corrNextIdx++;
        }
        corrNextIdx = Math.min(corrNextIdx, obStep);

        const corrSummary = corrections.map(([, v]) => v).join(', ');

        if (corrNextIdx >= ONBOARDING_STEPS.length) {
          setObMessages(prev => [...prev,
            { role: 'user', content: answer },
            { role: 'assistant', content: `Updated: ${corrSummary}. Planning now...` },
          ]);
          submitTripQuery(corrData);
        } else {
          const corrStep = ONBOARDING_STEPS[corrNextIdx];
          const corrQ = typeof corrStep.question === 'function' ? corrStep.question(corrData) : corrStep.question;
          setObMessages(prev => [...prev,
            { role: 'user', content: answer },
            { role: 'assistant', content: `Got it — updated: ${corrSummary}.` },
            { role: 'assistant', content: corrQ, chips: resolveChips(corrStep, corrData), ...(corrStep.cal && { cal: true }) },
          ]);
          setObStep(corrNextIdx);
        }
        return;
      }

      // Reject overly long answers only when extraction found nothing for this step —
      // a long answer is fine if it contains a recognisable value for the current field.
      const STEP_MAX_LEN = { dates: 120, departure: 30, passport: 30, travelers: 30, budget: 30, preferences: 100 };
      const stepMax = STEP_MAX_LEN[step.key];
      if (stepMax && answer.length > stepMax && !stepExtracted[step.key]) {
        const q = typeof step.question === 'function' ? step.question(obData) : step.question;
        setObMessages(prev => [...prev,
          { role: 'user', content: answer },
          { role: 'assistant', content: "That doesn't look like a valid answer for this step. " + q, chips: resolveChips(step, obData), ...(step.cal && { cal: true }) },
        ]);
        return;
      }

      // ── Normal step advancement ─────────────────────────────────────────────────
      // Use the cleanly-extracted value for this step (e.g. "4 days" not the raw
      // sentence), and merge any bonus fields into obData so we skip those steps.
      // bonusFields: new fields (not yet in obData) OR LLM-confirmed corrections to
      // existing fields. Regex-only extractions never overwrite an existing answer,
      // preventing false-positives like "fly from Paris" rewriting destination=Paris.
      const stepAnswer = stepExtracted[step.key] || answer;
      const bonusFields = Object.fromEntries(
        Object.entries(stepExtracted)
          .filter(([k, v]) =>
            k !== step.key &&
            !k.startsWith('_') &&
            v &&
            (!obData[k] || llmFields[k] !== undefined)
          )
      );
      let newData = { ...obData, [step.key]: stepAnswer, ...bonusFields };

      // If destination was corrected via bonusFields, clear departure when it now
      // matches the NEW destination (avoids source === destination confusion).
      if (bonusFields.destination && bonusFields.destination !== obData.destination) {
        const newDestLower = bonusFields.destination.toLowerCase();
        const depCode = (newData.departure || '').match(/^([A-Z]{3})/)?.[1];
        const depCityMatch = depCode ? PICKER_CITIES.find(c => c.code === depCode) : null;
        if (depCityMatch && depCityMatch.city.toLowerCase() === newDestLower) {
          delete newData.departure;
        }
      }

      setObData(newData);

      const safeData = Object.fromEntries(
        Object.entries(newData).map(([k, v]) => {
          if (typeof v !== 'string') return [k, v];
          if (isInjectionAttempt(v)) return [k, '[invalid]'];
          return [k, v.length > 60 ? v.slice(0, 57) + '...' : v];
        })
      );

      const userMsg = { role: 'user', content: answer };

      // Skip steps that were pre-filled by bonus extraction (or corrected).
      let nextIdx = obStep + 1;
      while (nextIdx < ONBOARDING_STEPS.length && safeData[ONBOARDING_STEPS[nextIdx].key]) {
        nextIdx++;
      }

      if (nextIdx < ONBOARDING_STEPS.length) {
        const next = ONBOARDING_STEPS[nextIdx];
        const q = typeof next.question === 'function' ? next.question(safeData) : next.question;
        const noted = Object.keys(bonusFields).filter(k => safeData[k] && safeData[k] !== '[invalid]');
        const msgs = [userMsg];
        if (noted.length > 0) {
          msgs.push({ role: 'assistant', content: `Also noted: ${noted.map(k => safeData[k]).join(' · ')}.` });
        }
        msgs.push({ role: 'assistant', content: q, chips: resolveChips(next, safeData), ...(next.cal && { cal: true }) });
        setObMessages(prev => [...prev, ...msgs]);
        setObStep(nextIdx);
      } else {
        setObMessages(prev => [...prev, userMsg, { role: 'assistant', content: 'Perfect. Planning your trip now...' }]);
        submitTripQuery(safeData);
      }
    } finally {
      // Always release the guard — whether the function returned normally,
      // via an early return, or threw an exception.
      obPendingRef.current = false;
      setObPending(false);
    }
  };

  // Chip click = a preset value we control → trusted, skips per-answer validation.
  // obPendingRef guard prevents double-fire while the async function is in flight.
  const handleObChip = (chip) => {
    if (obPendingRef.current) return;
    advanceOnboarding(chip, { trusted: true });
  };
  const handleObSubmit = (e) => {
    if (e) e.preventDefault();
    if (!prompt.trim() || nodeState.isLoading || obPendingRef.current) return;
    advanceOnboarding(prompt.trim());
  };

  const otherSessions = [...new Set([...sessions, activeSession])].filter(s => s !== activeSession);

  const t = dark ? {
    bg:        'transparent',
    surface:   'rgba(20, 26, 38, 0.82)',
    surfaceHi: 'rgba(26, 33, 47, 0.92)',
    border:    'rgba(255,255,255,0.08)',
    borderHi:  'rgba(255,255,255,0.16)',
    text:      '#eef1f6',
    muted:     '#97a1b2',
    accent:    '#42c0e6',
    accentGlow:'rgba(66, 192, 230, 0.18)',
    green:     '#4cc38a',
    amber:     '#d6a062',
    red:       '#e07a60',
    gold:      '#d6a062',
    goldSoft:  'rgba(214,160,98,0.16)',
    sidebarBg: 'rgba(14, 18, 26, 0.90)',
  } : {
    bg:        'transparent',
    surface:   'rgba(255, 253, 250, 0.82)',
    surfaceHi: 'rgba(250, 246, 240, 0.94)',
    border:    'rgba(74,62,48,0.11)',
    borderHi:  'rgba(74,62,48,0.22)',
    text:      '#241f19',
    muted:     '#7c7064',
    accent:    '#0d6e87',
    accentGlow:'rgba(13, 110, 135, 0.12)',
    green:     '#2c7a55',
    amber:     '#a9712f',
    red:       '#b04a30',
    gold:      '#a9712f',
    goldSoft:  'rgba(169,113,47,0.12)',
    sidebarBg: 'rgba(247, 243, 237, 0.90)',
  };
  const scoreColor = s => scoreTone(s, t);
  const hasPlan = !planBlocked && hasUsableFinalPlan(agentState?.final_plan);
  const travelerCount = getTravelerCount(agentState, messages);
  const activeFlightIndex = typeof activeCard === 'string' && activeCard.startsWith('flight_')
    ? Number(activeCard.split('_')[1])
    : null;
  const activeFlightTrip = Number.isInteger(activeFlightIndex)
    ? getBudgetBreakdown(agentState?.final_plan || {}, agentState?.trip_context || {}, travelerCount).trips[activeFlightIndex]
    : null;
  const activeHotelIndex = typeof activeCard === 'string' && activeCard.startsWith('hotel_')
    ? Number(activeCard.split('_')[1])
    : null;
  const activeHotel = Number.isInteger(activeHotelIndex)
    ? getBudgetBreakdown(agentState?.final_plan || {}, agentState?.trip_context || {}, travelerCount).hotels[activeHotelIndex]
    : null;

  return (
    <GoogleOAuthProvider clientId={GOOGLE_CLIENT_ID}>
    <>
      {showSplash && <SplashScreen animationsOn={animationsOn} onEnter={async (user) => {
        // Vector 3: establish the signed HTTP-only session cookie BEFORE any
        // session-scoped fetch/SSE fires (state, chat, resume now require it).
        try {
          await fetch(`${BASE_URL}/auth/session`, {
            method: 'POST',
            credentials: 'include',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(
              user.type === 'google' ? { credential: user.credential } : { guest: true }
            ),
          });
        } catch { /* offline/dev: proceed; protected calls will 401 until reachable */ }
        setCurrentUser(user);
        if (user.type === 'google') {
          // Restore or create a session namespaced to this Google user
          const storageKey = `activeSession_${user.sub}`;
          const savedSession = localStorage.getItem(storageKey);
          const session = savedSession || `${user.sub}_${crypto.randomUUID()}`;
          if (!savedSession) localStorage.setItem(storageKey, session);
          setActiveSession(session);
          // Restore their session list
          const savedSessions = localStorage.getItem(`allSessions_${user.sub}`);
          if (savedSessions) setSessions(JSON.parse(savedSessions));
          try {
            const savedNames = localStorage.getItem(`sessionNames_${user.sub}`);
            setSessionNames(savedNames ? JSON.parse(savedNames) : {});
          } catch {
            setSessionNames({});
          }
        } else {
          // Guest: fresh random session, no persistence
          setActiveSession(crypto.randomUUID());
          setSessions([]);
          try {
            const savedNames = localStorage.getItem('sessionNames');
            setSessionNames(savedNames ? JSON.parse(savedNames) : {});
          } catch {
            setSessionNames({});
          }
        }
        setShowSplash(false);
      }} />}

      <div style={{ display:'flex', height:'100vh', fontFamily:"'Geist', system-ui, sans-serif", color:t.text, overflow:'hidden', position:'relative' }}>
        <style>{`
          @import url('https://fonts.googleapis.com/css2?family=Geist:wght@300..700&family=Newsreader:ital,opsz,wght@0,6..72,400..600;1,6..72,400&display=swap');
          *, *::before, *::after { box-sizing:border-box; margin:0; padding:0; }
          * { transition-property: background-color, background, color, border-color, box-shadow, fill; transition-duration: 0.4s; transition-timing-function: ease-in-out; }
          .plane-trail, .plane-trail *, .world-dots, .spin, .no-transition { transition: none !important; }
          .leaflet-container, .leaflet-container * { transition: none !important; }

          .bg-canvas { position:fixed; inset:0; z-index:0; background: ${dark ? 'linear-gradient(135deg, #090d16 0%, #121824 40%, #1a2333 70%, #0e131f 100%)' : 'linear-gradient(135deg, #f5efe6 0%, #eae1d4 30%, #fdfbf7 70%, #f2eae1 100%)'}; }
          .bg-canvas::before { content:''; position:absolute; inset:0; background-image: radial-gradient(ellipse 80% 60% at 20% 20%, ${t.accentGlow} 0%, transparent 60%), radial-gradient(ellipse 60% 80% at 80% 80%, ${dark?'rgba(147,197,253,0.05)':'rgba(99,102,241,0.03)'} 0%, transparent 60%); }

          .plane-trail { position:fixed; z-index:1; pointer-events:none; }
          .plane-1 { top:8%;  animation: flyAcross1 22s linear infinite; }
          .plane-2 { top:28%; animation: flyAcross1 35s linear infinite 8s; }
          .plane-3 { top:55%; animation: flyAcross2 28s linear infinite 4s; }
          .plane-4 { top:72%; animation: flyAcross1 40s linear infinite 14s; }
          .plane-5 { top:42%; animation: flyAcross2 18s linear infinite 2s; }
          @keyframes flyAcross1 { 0% { transform: translateX(-150px) translateY(0px) scaleX(1); opacity:0; } 5% { opacity:1; } 95% { opacity:1; } 100% { transform: translateX(110vw) translateY(-30px) scaleX(1); opacity:0; } }
          @keyframes flyAcross2 { 0% { transform: translateX(110vw) translateY(0px) scaleX(-1); opacity:0; } 5% { opacity:1; } 95% { opacity:1; } 100% { transform: translateX(-150px) translateY(20px) scaleX(-1); opacity:0; } }

          .world-dots { position:fixed; inset:0; z-index:1; pointer-events:none; background-image: radial-gradient(circle, ${dark?'rgba(255,255,255,0.05)':'rgba(0,0,0,0.04)'} 1px, transparent 1px); background-size: 32px 32px; mask-image: radial-gradient(ellipse 90% 80% at 50% 50%, black 30%, transparent 80%); -webkit-mask-image: radial-gradient(ellipse 90% 80% at 50% 50%, black 30%, transparent 80%); animation: driftGrid 75s linear infinite; }
          @keyframes driftGrid { from { background-position:0 0; } to { background-position:32px 32px; } }
          ${!animationsOn ? '.plane-trail { display: none !important; } .world-dots { animation: none !important; }' : ''}

          ::-webkit-scrollbar { width:4px; } ::-webkit-scrollbar-track { background:transparent; } ::-webkit-scrollbar-thumb { background:${t.border}; border-radius:2px; }

          .spin { animation: spin 0.9s linear infinite; } @keyframes spin { to { transform:rotate(360deg); } }
          @keyframes fadeUp { from{opacity:0;transform:translateY(12px)} to{opacity:1;transform:translateY(0)} }
          .fade-up { animation: fadeUp 0.4s cubic-bezier(0.16, 1, 0.3, 1) forwards; }

          .npill { display:inline-flex; align-items:center; gap:6px; padding:4px 12px; border-radius:20px; font-size:11.5px; font-weight:600; border:1px solid; }
          .npill-active  { background:${t.accentGlow}; border-color:${t.accent}; color:${t.accent}; }
          .npill-done    { background:${dark?'rgba(16,185,129,0.1)':'rgba(21,128,61,0.08)'}; border-color:${t.green}; color:${t.green}; }
          .npill-waiting { background:transparent; border-color:${t.border}; color:${t.muted}; }

          .bubble { padding:18px 22px; border-radius:16px; font-size:14.5px; line-height:1.75; word-break:break-word; border:1px solid; position: relative; z-index: 2; backdrop-filter: blur(10px); }
          .bubble-user  { background: ${dark ? 'rgba(30, 41, 59, 0.7)' : 'rgba(235, 227, 214, 0.85)'}; border-color: ${dark ? 'rgba(255,255,255,0.08)' : 'rgba(2,132,199,0.1)'}; }
          .bubble-agent { background: ${t.surface}; border-color: ${t.border}; }

          .md-h1 { font-size:20px; font-weight:700; margin:18px 0 10px; letter-spacing: -0.01em; } .md-h2 { font-size:17px; font-weight:600; margin:16px 0 8px; color:${t.accent}; } .md-h3 { font-size:15px; font-weight:600; margin:12px 0 6px; } .md-p { margin:6px 0; } .md-ul { padding-left:20px; margin:6px 0; } .md-ul li { margin:4px 0; }

          .glass { background:${t.surface}; border:1px solid ${t.border}; border-radius:14px; position: relative; z-index: 2; backdrop-filter: blur(10px); }

          .sess-row { display:flex; align-items:center; justify-content:space-between; padding:9px 12px; border-radius:9px; cursor:pointer; font-size:12.5px; border:1px solid transparent; }
          .sess-row:hover { background:${dark?'rgba(255,255,255,0.04)':'rgba(2,132,199,0.04)'}; border-color:${t.border}; }
          .sess-row.active { background:${dark?'rgba(56,189,248,0.12)':'rgba(2,132,199,0.06)'}; border-color:${dark?'rgba(56,189,248,0.3)':'rgba(2,132,199,0.2)'}; font-weight: 500; }

          .btn { display:inline-flex; align-items:center; justify-content:center; gap:8px; border:none; border-radius:10px; cursor:pointer; font-family:inherit; font-weight:600; font-size:13px; position: relative; z-index: 2; transition: all 0.15s ease; }
          .btn:disabled { opacity:0.4; cursor:not-allowed; }
          .btn-primary { background:${t.accent}; color: ${dark ? '#111622' : '#ffffff'}; }
          .btn-primary:hover:not(:disabled) { filter:brightness(1.1); box-shadow:0 0 16px ${t.accentGlow}; }
          .btn-ghost { background:transparent; color:${t.muted}; }
          .btn-ghost:hover:not(:disabled) { background:${dark ? 'rgba(255, 255, 255, 0.05)' : 'rgba(0, 0, 0, 0.05)'}; color:${t.text}; }
          .btn-outline { background:transparent; color:${t.text}; border:1px solid ${t.border}; }
          .btn-outline:hover:not(:disabled) { background:${dark ? 'rgba(255, 255, 255, 0.03)' : 'rgba(0, 0, 0, 0.02)'}; border-color:${t.borderHi}; }

          /* Modals Buttons */
          .btn-green { background:${t.green}; color:#fff; }
          .btn-green:hover:not(:disabled) { background:#059669; }
          .btn-amber { background:${dark?'rgba(251,191,36,0.12)':'rgba(180,83,9,0.08)'}; color:${t.amber}; border:1px solid ${dark?'rgba(251,191,36,0.25)':'rgba(180,83,9,0.2)'}; }
          .btn-amber:hover:not(:disabled) { background:${dark?'rgba(251,191,36,0.2)':'rgba(180,83,9,0.15)'}; }
          .btn-red { background:${dark?'rgba(248,113,113,0.08)':'rgba(185,28,28,0.06)'}; color:${t.red}; border:1px solid ${dark?'rgba(248,113,113,0.2)':'rgba(185,28,28,0.18)'}; }
          .btn-red:hover:not(:disabled) { background:${dark?'rgba(248,113,113,0.15)':'rgba(185,28,28,0.12)'}; }

          .input-wrap { display:flex; align-items:center; gap:12px; padding:12px 16px; background:${t.surfaceHi}; border:1px solid ${t.border}; border-radius:14px; transition:border-color 0.2s, box-shadow 0.2s; }
          .input-wrap:focus-within { border-color:${t.accent}; box-shadow:0 4px 20px ${t.accentGlow}; }
          .input-field { flex:1; background:none; border:none; outline:none; color:${t.text}; font-family:inherit; font-size:14.5px; }
          .input-field::placeholder { color:${t.muted}; }

          .form-input { width: 100%; padding: 12px 14px; background: ${dark ? 'rgba(0,0,0,0.2)' : 'rgba(255,255,255,0.5)'}; border: 1px solid ${t.border}; border-radius: 10px; color: ${t.text}; font-family: inherit; font-size: 14px; outline: none; transition: border-color 0.2s; }
          .form-input:focus { border-color: ${t.accent}; }

          .dynamic-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(240px, 1fr)); gap: 16px; }
          .dynamic-card { padding: 18px 20px; border-radius: 18px; border: 1px solid ${t.border}; background: ${dark ? 'rgba(18, 24, 35, 0.92)' : 'rgba(255, 255, 255, 0.95)'}; display: flex; flex-direction: column; gap: 12px; transition: transform 0.25s ease, border-color 0.25s ease, box-shadow 0.25s ease; cursor: pointer; box-shadow: 0 16px 36px rgba(0,0,0,0.08); }
          .dynamic-card:hover { transform: translateY(-4px); border-color: ${t.accent}; box-shadow: 0 24px 52px ${dark ? 'rgba(0,0,0,0.22)' : 'rgba(0,0,0,0.16)'}; }

          .menu-item { display:flex; align-items:center; justify-content:space-between; padding:10px 14px; font-size:13px; cursor:pointer; }
          .menu-item:hover { background:${dark?'rgba(255,255,255,0.04)':'rgba(2,132,199,0.04)'}; }
          .menu-danger { color:${t.red}; }

           @media print {
                .no-print, .sidebar, .left-panel header, .right-panel header, .btn, .input-wrap, .bg-canvas, .world-dots, .plane-trail {
                    display: none !important;
                }

                /* פותחים את ה-Container של התוכן */
                body, html, #root { height: auto !important; overflow: visible !important; }

                /* מוודאים שהתוכן המרכזי תופס את כל הדף */
                .left-panel, .right-panel {
                    display: block !important;
                    width: 100% !important;
                    overflow: visible !important;
                    position: static !important;
                }

                /* עיצוב הבועות והכרטיסיות להדפסה */
                .bubble, .dynamic-card {
                    border: 1px solid #ccc !important;
                    background: #fff !important;
                    color: #000 !important;
                    margin-bottom: 15px !important;
                    page-break-inside: avoid !important;
                    display: block !important;
                    width: 100% !important;
                }

                /* תיקון טקסט בתוך הבועות */
                .bubble *, .dynamic-card * {
                    color: #000 !important;
                }
          }

          /* --- התצוגה ה"סקסית" החדשה של רשימות מתוך קאש --- */
          .cache-modal-md { display: flex; flex-direction: column; gap: 16px; font-family: inherit; }
          .cache-modal-md ul, .cache-modal-md ol { list-style: none; padding: 0; margin: 12px 0; display: flex; flex-direction: column; gap: 10px; }
          .sexy-list { display: flex; flex-direction: column; gap: 10px; margin-top: 8px; width: 100%; }
          .sexy-list-item {
            background: ${dark ? 'rgba(255,255,255,0.03)' : 'rgba(0,0,0,0.02)'};
            padding: 14px 18px;
            border-radius: 12px;
            border-left: 4px solid ${t.accent};
            display: flex;
            flex-direction: column;
            gap: 4px;
            transition: all 0.25s ease;
            box-shadow: 0 4px 12px rgba(0,0,0,0.02);
          }
          .sexy-list-item:hover {
            transform: translateX(5px);
            background: ${dark ? 'rgba(255,255,255,0.05)' : 'rgba(0,0,0,0.04)'};
            border-color: ${t.green};
          }
          .sexy-list-item-title { font-size: 14.5px; font-weight: 500; color: ${t.text}; line-height: 1.5; }
        `}</style>

        {/* ── Background layers ── */}
        <div className="bg-canvas" />
        <div className="world-dots" />

        {animationsOn && [
          { cls:'plane-1', size:90,  color: t.accent, opacity: dark?0.35:0.25 },
          { cls:'plane-2', size:55,  color: t.accent, opacity: dark?0.22:0.14 },
          { cls:'plane-3', size:110, color: t.accent, opacity: dark?0.30:0.20 },
          { cls:'plane-4', size:40,  color: t.accent, opacity: dark?0.25:0.12 },
          { cls:'plane-5', size:75,  color: t.accent, opacity: dark?0.28:0.18 },
        ].map(({ cls, size, color, opacity }) => (
          <div key={cls} className={`plane-trail ${cls}`} style={{ opacity }}>
            <svg width={size} height={size*0.45} viewBox="0 0 80 36" fill={color}>
              <path d="M76 18L4 2l6 14-6 2 6 14 72-14z"/>
              <path d="M10 16l-4 8 20-4" opacity="0.5"/>
            </svg>
          </div>
        ))}

        {/* ── Sidebar (ChatGPT-style) ── */}
        <div className="no-print" style={{
          width: sidebarOpen ? 220 : 0, minWidth: sidebarOpen ? 220 : 0,
          overflow: 'hidden', transition: 'width 0.3s cubic-bezier(0.16, 1, 0.3, 1), min-width 0.3s cubic-bezier(0.16, 1, 0.3, 1)',
          borderRight: `1px solid ${t.border}`, background: t.sidebarBg, backdropFilter: 'blur(15px)',
          display: 'flex', flexDirection: 'column', position: 'relative', zIndex: 10,
        }}>
          <div style={{ padding: '14px 10px', width: 220, display: 'flex', flexDirection: 'column', height: '100%' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 14, padding: '2px 4px' }}>
              <span style={{ fontSize: 15, fontWeight: 800, color: t.text, letterSpacing: '-0.03em' }}>marco</span>
              <button className="btn btn-ghost" style={{ padding: 6, borderRadius: 8 }} onClick={() => setSidebarOpen(false)}><Icons.Menu size={15} /></button>
            </div>

            <button className="btn btn-outline" style={{ padding: '9px 12px', marginBottom: 14, width: '100%', fontSize: 13, borderRadius: 10, display: 'flex', alignItems: 'center', gap: 6, justifyContent: 'center' }} onClick={handleNewPlan}>
              <span style={{ fontSize: 16, lineHeight: 1 }}>+</span> New Journey
            </button>

            <div style={{ flex: 1, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 1 }}>
              <div style={{ fontSize: 10, fontWeight: 700, color: t.muted, letterSpacing: '0.08em', textTransform: 'uppercase', padding: '2px 8px', marginBottom: 2 }}>Current</div>
              <div className="sess-row active" style={{ cursor: 'default', borderRadius: 8, padding: '8px 10px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, overflow: 'hidden', flex: 1 }}>
                  {editingSession === activeSession ? (
                    <input autoFocus value={editValue} onChange={e => setEditValue(e.target.value)} onBlur={() => handleSaveEdit(activeSession)} onKeyDown={e => { if (e.key === 'Enter') handleSaveEdit(activeSession); if (e.key === 'Escape') setEditingSession(null); }} onClick={e => e.stopPropagation()} style={{ background: 'transparent', border: `1px solid ${t.accent}`, color: t.text, outline: 'none', borderRadius: 4, padding: '2px 6px', fontSize: 'inherit', width: '100%', fontFamily: 'inherit' }} />
                  ) : (
                    <span style={{ fontSize: 13, fontWeight: 500, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: t.text }}>
                      {sessionNames[activeSession] || 'New journey'}
                    </span>
                  )}
                </div>
                {!editingSession && (
                  <div style={{ display: 'flex', gap: 1, flexShrink: 0 }}>
                    <SidebarIconButton onClick={e => handleStartEdit(activeSession, e)} icon={Icons.Pencil} title="Rename" t={t} dark={dark} />
                    <SidebarIconButton onClick={e => handleDelete(activeSession, e)} icon={Icons.Trash} title="Delete" t={t} dark={dark} />
                  </div>
                )}
              </div>

              {otherSessions.length > 0 && (
                <>
                  <div style={{ fontSize: 10, fontWeight: 700, color: t.muted, letterSpacing: '0.08em', textTransform: 'uppercase', padding: '8px 8px 2px', marginTop: 6 }}>History</div>
                  {otherSessions.map(s => (
                    <div key={s} className="sess-row" style={{ borderRadius: 8, padding: '8px 10px' }} onClick={() => setActiveSession(s)}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6, overflow: 'hidden', flex: 1 }}>
                        {editingSession === s ? (
                          <input autoFocus value={editValue} onChange={e => setEditValue(e.target.value)} onBlur={() => handleSaveEdit(s)} onKeyDown={e => { if (e.key === 'Enter') handleSaveEdit(s); if (e.key === 'Escape') setEditingSession(null); }} onClick={e => e.stopPropagation()} style={{ background: 'transparent', border: `1px solid ${t.accent}`, color: t.text, outline: 'none', borderRadius: 4, padding: '2px 6px', fontSize: 'inherit', width: '100%', fontFamily: 'inherit' }} />
                        ) : (
                          <span style={{ fontSize: 13, color: t.muted, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {sessionNames[s] || s.substring(0, 14) + '…'}
                          </span>
                        )}
                      </div>
                      {editingSession !== s && (
                        <div style={{ display: 'flex', gap: 1, flexShrink: 0 }}>
                          <SidebarIconButton onClick={e => handleStartEdit(s, e)} icon={Icons.Pencil} title="Rename" t={t} dark={dark} />
                          <SidebarIconButton onClick={e => handleDelete(s, e)} icon={Icons.Trash} title="Delete" t={t} dark={dark} />
                        </div>
                      )}
                    </div>
                  ))}
                </>
              )}
            </div>
          </div>
        </div>

        {/* ── Main: Chat + Map ── */}
        <div style={{ flex: 1, display: 'flex', overflow: 'hidden', position: 'relative', zIndex: 5 }}>

          {/* ── Chat Panel ── */}
          <div className="left-panel" style={{ flex: hasPlan ? '0 0 clamp(360px,38%,520px)' : '1 1 100%', display: isMobile && hasPlan && mobileView === 'trip' ? 'none' : 'flex', flexDirection: 'column', minWidth: 0, background: dark ? 'rgba(10, 15, 24, 0.4)' : 'rgba(250, 248, 245, 0.4)', overflow: 'hidden', transition: 'flex 0.55s cubic-bezier(0.16,1,0.3,1)' }}>

            {/* ── Header (Apple-level) ── */}
            <div style={{ height: 52, display: 'flex', alignItems: 'center', padding: '0 16px 0 20px', gap: 6, borderBottom: `1px solid ${t.border}`, backdropFilter: 'blur(20px)', position: 'relative', zIndex: 10, flexShrink: 0 }}>
              {!sidebarOpen && (
                <button className="btn btn-ghost" style={{ padding: 7, borderRadius: 8, flexShrink: 0 }} onClick={() => setSidebarOpen(true)}>
                  <Icons.Menu size={15} />
                </button>
              )}

              {/* Marco wordmark */}
              <div style={{ display: 'flex', alignItems: 'center', gap: 9, flex: 1, minWidth: 0 }}>
                <div style={{ width: 32, height: 32, borderRadius: 9, background: t.accent, display: 'flex', alignItems: 'center', justifyContent: 'center', color: dark ? '#111622' : '#fff', flexShrink: 0 }}>
                  <Icons.Compass size={16} />
                </div>
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontSize: 16, fontWeight: 600, fontFamily: "'Newsreader', Georgia, serif", color: t.text, lineHeight: 1.15, letterSpacing: '-0.01em' }}>marco</div>
                  <div style={{ fontSize: 9, fontWeight: 700, color: t.muted, letterSpacing: '0.14em', textTransform: 'uppercase', lineHeight: 1, marginTop: 1 }}>AI Travel Concierge</div>
                </div>
              </div>

              {/* Loading pill */}
              {nodeState.isLoading && (
                <div style={{ display: 'flex', alignItems: 'center', gap: 5, padding: '3px 10px', borderRadius: 20, background: t.accentGlow, border: `1px solid ${t.accent}40`, flexShrink: 0 }}>
                  <Spinner />
                  <span style={{ fontSize: 11, fontWeight: 600, color: t.accent }}>Planning…</span>
                </div>
              )}

              {/* Controls */}
              <div style={{ display: 'flex', alignItems: 'center', gap: 1, flexShrink: 0 }}>
                {/* Logs — admin-only (Issue #2: /logs/stream require_admin) */}
                {isAdmin && (
                  <button className="btn btn-ghost" onClick={() => setLogsOpen(o => !o)} title="Backend logs" style={{ padding: 7, borderRadius: 8, position: 'relative', color: logsOpen ? '#38bdf8' : t.muted, fontSize: 15 }}>
                    <Icons.Monitor size={15} />
                    {logLines.length > 0 && <span style={{ position: 'absolute', top: 5, right: 5, width: 5, height: 5, borderRadius: '50%', background: '#38bdf8' }} />}
                  </button>
                )}

                {/* + New trip */}
                <button className="btn btn-ghost" onClick={handleNewPlan} title="New trip" style={{ padding: '5px 9px', borderRadius: 8, color: t.muted, fontSize: 12, fontWeight: 700, gap: 4 }}>
                  <Icons.Plus size={12} /> New
                </button>

                {/* Security scorecard button — shows threat count badge when > 0 */}
                <button
                  className="btn btn-ghost"
                  onClick={() => setScorecardOpen(v => !v)}
                  title="Security scorecard"
                  style={{ padding: 7, borderRadius: 8, color: (scorecard?.total ?? 0) > 0 ? '#34d399' : t.muted, position: 'relative' }}
                >
                  <Icons.Shield size={15} />
                  {(scorecard?.total ?? 0) > 0 && (
                    <span style={{ position: 'absolute', top: 1, right: 1, background: '#34d399', color: '#000', borderRadius: '50%', fontSize: 8, fontWeight: 800, width: 12, height: 12, display: 'flex', alignItems: 'center', justifyContent: 'center', lineHeight: 1 }}>
                      {scorecard.total > 9 ? '9+' : scorecard.total}
                    </span>
                  )}
                </button>

                {/* Theme toggle */}
                <button className="btn btn-ghost" onClick={() => setTheme(dark ? 'light' : 'dark')} title={dark ? 'Switch to light' : 'Switch to dark'} style={{ padding: 7, borderRadius: 8, color: t.muted }}>
                  {dark ? <Icons.Sun size={15} /> : <Icons.Moon size={15} />}
                </button>

                {/* More menu */}
                <div ref={menuRef} style={{ position: 'relative' }}>
                  <button className="btn btn-ghost" style={{ padding: 7, borderRadius: 8, color: t.muted }} onClick={() => setMenuOpen(v => !v)}>
                    <Icons.More size={15} />
                  </button>
                  {menuOpen && (
                    <div style={{ position: 'absolute', right: 0, top: 'calc(100% + 8px)', width: 200, background: t.surfaceHi, border: `1px solid ${t.border}`, borderRadius: 14, boxShadow: `0 16px 48px ${dark ? 'rgba(0,0,0,0.55)' : 'rgba(0,0,0,0.12)'}`, overflow: 'hidden', zIndex: 100 }}>
                      <div className="menu-item" onClick={handleRefresh}>Refresh Session</div>
                      <div style={{ height: 1, background: t.border }} />
                      <div className="menu-item" onClick={() => { setAnimationsOn(v => !v); setMenuOpen(false); }}>
                        {animationsOn ? 'Disable' : 'Enable'} animations
                      </div>
                      <div style={{ height: 1, background: t.border }} />
                      <div className="menu-item" onClick={e => handlePrint(e)}>Print itinerary</div>
                      <div style={{ height: 1, background: t.border }} />
                      <div className="menu-item menu-danger" onClick={handleReset}>Erase all data</div>
                    </div>
                  )}
                </div>

                <div style={{ width: 1, height: 18, background: t.border, margin: '0 6px' }} />

                {/* User avatar */}
                {currentUser?.type === 'google' ? (
                  <div ref={userMenuRef} style={{ position: 'relative' }}>
                    <div
                      onClick={() => setUserMenuOpen(o => !o)}
                      style={{ width: 28, height: 28, borderRadius: '50%', overflow: 'hidden', border: `2px solid ${t.border}`, flexShrink: 0, cursor: 'pointer', transition: 'border-color 0.2s' }}
                      onMouseEnter={e => e.currentTarget.style.borderColor = t.accent}
                      onMouseLeave={e => e.currentTarget.style.borderColor = t.border}
                    >
                      {currentUser.picture
                        ? <img src={currentUser.picture} alt="" style={{ width: '100%', height: '100%', objectFit: 'cover', display: 'block' }} />
                        : <div style={{ width: '100%', height: '100%', background: t.accent, display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 11, fontWeight: 700, color: '#fff' }}>{currentUser.email?.[0]?.toUpperCase() || 'U'}</div>}
                    </div>
                    {userMenuOpen && (
                      <div style={{ position: 'absolute', top: 38, right: 0, minWidth: 200, background: dark ? '#1e2533' : '#ffffff', border: `1px solid ${t.border}`, borderRadius: 14, boxShadow: '0 12px 36px rgba(0,0,0,0.16)', zIndex: 1000, overflow: 'hidden' }}>
                        <div style={{ padding: '14px 16px', borderBottom: `1px solid ${t.border}` }}>
                          {currentUser.name && <div style={{ fontSize: 13, fontWeight: 600, color: t.text, marginBottom: 2 }}>{currentUser.name}</div>}
                          <div style={{ fontSize: 11, color: t.muted, overflow: 'hidden', textOverflow: 'ellipsis' }}>{currentUser.email}</div>
                        </div>
                        <button onClick={() => { setUserMenuOpen(false); setCurrentUser(null); setShowSplash(true); setMessages([]); setSessions([]); }} style={{ width: '100%', padding: '11px 16px', background: 'transparent', border: 'none', cursor: 'pointer', textAlign: 'left', fontSize: 13, fontWeight: 500, color: '#ef4444', fontFamily: "'Geist', system-ui, sans-serif" }}>Sign out</button>
                      </div>
                    )}
                  </div>
                ) : (
                  <button onClick={() => { setShowSplash(true); setCurrentUser(null); setMessages([]); setSessions([]); }} title="Home" style={{ width: 28, height: 28, borderRadius: '50%', background: dark ? 'rgba(255,255,255,0.06)' : 'rgba(0,0,0,0.06)', border: `1px solid ${t.border}`, cursor: 'pointer', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 14, color: t.muted }}>←</button>
                )}
              </div>
            </div>

            {/* Messages */}
            <div ref={messagesScrollRef} style={{ flex: 1, overflowY: 'auto', display: 'flex', flexDirection: 'column', padding: '28px 0' }}>
              <div style={{ maxWidth: 720, width: '100%', margin: '0 auto', padding: '0 24px', display: 'flex', flexDirection: 'column', gap: 22 }}>

                {/* Per-turn security events (quarantine, PII, URL block, etc.) */}
                {securityEvents.length > 0 && (
                  <div className="fade-up">
                    <SecurityEventsPanel events={securityEvents} dark={dark} />
                  </div>
                )}

                {/* Circuit-breaker trip notice (LLM10) */}
                {circuitBreakerTripped && (
                  <div className="fade-up" style={{ background: dark ? 'rgba(251,146,60,0.12)' : '#fff7ed', border: '1px solid rgba(251,146,60,0.35)', borderRadius: 12, padding: '12px 16px', display: 'flex', alignItems: 'flex-start', gap: 10 }}>
                    <span style={{ fontSize: 18, flexShrink: 0 }}>⚠️</span>
                    <div>
                      <div style={{ fontWeight: 700, fontSize: 13, color: '#f97316', marginBottom: 2 }}>Partial plan — complexity limit reached</div>
                      <div style={{ fontSize: 12, color: dark ? '#fed7aa' : '#9a3412', lineHeight: 1.5 }}>
                        Marco's planning agent hit its iteration budget (LLM10 circuit breaker). The plan above is based on the data gathered so far. Try a simpler query or fewer destinations for a complete plan.
                      </div>
                    </div>
                  </div>
                )}

                {/* Enrichment status notice — shown when context enrichment ran or was skipped */}
                {enrichmentStatus && enrichmentStatus !== 'completed' && enrichmentStatus !== '' && (
                  <div className="fade-up" style={{ background: dark ? 'rgba(99,102,241,0.08)' : 'rgba(99,102,241,0.05)', border: '1px solid rgba(99,102,241,0.2)', borderRadius: 10, padding: '8px 14px', fontSize: 12, color: t.muted }}>
                    <span style={{ fontWeight: 600, color: t.accent }}>Context enrichment: </span>{enrichmentStatus}
                  </div>
                )}

                {/* Live web sources badge — shown inline when plan used live web data */}
                {usedWebSource && hasStartedChat && (
                  <div className="fade-up" style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11, color: '#818cf8', fontWeight: 600 }}>
                    <span>🌐</span>
                    <span>Live web data was used for this plan</span>
                  </div>
                )}

                {/* Empty state — welcoming hero above the onboarding pills (Epic 3) */}
                {!hasStartedChat && messages.length === 0 && (
                  <div className="fade-up" style={{ textAlign: 'center', padding: '8px 0 4px' }}>
                    <div style={{ marginBottom: 10, color: t.accent, display: 'flex', justifyContent: 'center' }}><Icons.Compass size={40} /></div>
                    <h2 style={{ fontSize: 24, fontWeight: 800, letterSpacing: '-0.02em', color: t.text, margin: '0 0 6px' }}>
                      Plan your next adventure
                    </h2>
                    <p style={{ fontSize: 14, color: t.muted, margin: '0 auto', maxWidth: 420, lineHeight: 1.5 }}>
                      Tell me where you’re headed — or pick a starter below and I’ll build a full itinerary, flights, stays and a live map.
                    </p>
                  </div>
                )}

                {/* Onboarding flow */}
                {!hasStartedChat && messages.length === 0 && obMessages.map((m, i) => (
                  <div key={i} className="fade-up" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                    <span style={{ fontSize: 10, fontWeight: 700, color: t.muted, textTransform: 'uppercase', letterSpacing: '0.1em', alignSelf: m.role === 'user' ? 'flex-end' : 'flex-start' }}>
                      {m.role === 'user' ? 'you' : 'marco'}
                    </span>
                    {m.role === 'user' && m.content.length > 120
                      ? <div style={{ maxWidth: '85%', alignSelf: 'flex-end' }}><UserLongBubble content={m.content} threshold={120} /></div>
                      : <div className={`bubble ${m.role === 'user' ? 'bubble-user' : 'bubble-agent'}`} style={{ maxWidth: '85%', alignSelf: m.role === 'user' ? 'flex-end' : 'flex-start' }}>
                          {m.content}
                        </div>
                    }
                    {/* Inline date-range calendar for the "dates" onboarding step */}
                    {m.role === 'assistant' && i === obMessages.length - 1 && m.cal && !obPending && (
                      <div className="fade-up" style={{ marginTop: 8, padding: '14px 16px', background: dark ? 'rgba(20,26,38,0.92)' : 'rgba(255,255,255,0.96)', border: `1px solid ${t.border}`, borderRadius: 14, maxWidth: 310 }}>
                        <DateRangeCalendar
                          draftStart={draftStart} draftEnd={draftEnd}
                          calY={calY} calM={calM}
                          onPickDay={handleCalPickDay}
                          onPrevMonth={handleCalPrevMonth}
                          onNextMonth={handleCalNextMonth}
                          onConfirm={handleObCalConfirm}
                          t={t} dark={dark}
                        />
                      </div>
                    )}
                    {m.role === 'assistant' && i === obMessages.length - 1 && m.chips && (
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 8 }}>
                        {m.chips.map(chip => (
                          <button key={chip} onClick={() => handleObChip(chip)} disabled={obPending} className="btn btn-outline" style={{ padding: '7px 16px', fontSize: 13, borderRadius: 20, fontWeight: 500, opacity: obPending ? 0.5 : 1 }}>
                            {chip}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                ))}

                {/* Backend chat messages */}
                {(hasStartedChat || messages.length > 0) && messages.map((msg, idx) => (
                  <div key={idx} className="fade-up" style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    <span style={{ fontSize: 10, fontWeight: 700, color: t.muted, textTransform: 'uppercase', letterSpacing: '0.1em', alignSelf: msg.role === 'user' ? 'flex-end' : 'flex-start' }}>
                      {msg.role === 'user' ? 'you' : 'marco'}
                    </span>
                    <div style={{ maxWidth: msg.role === 'user' ? '85%' : '100%', alignSelf: msg.role === 'user' ? 'flex-end' : 'flex-start' }}>
                      <MemoizedMessage msg={msg} />
                    </div>
                  </div>
                ))}

                {/* Post-rejection city correction chips — shown after a BLOCKED_CITY reply */}
                {showCityCorrection && lastObData && !nodeState.isLoading && (
                  <div className="fade-up" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    <span style={{ fontSize: 10, fontWeight: 700, color: t.muted, textTransform: 'uppercase', letterSpacing: '0.1em' }}>marco</span>
                    <div className="bubble bubble-agent" style={{ border: `1px solid ${t.border}` }}>
                      Which city would you like to travel to instead?
                    </div>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                      {Object.entries(_DEST_ALIAS_MAP)
                        .filter(([alias, city]) => alias === city.toLowerCase())  // canonical names only
                        .map(([, city]) => (
                          <button key={city} className="btn btn-outline" style={{ padding: '7px 16px', fontSize: 13, borderRadius: 20, fontWeight: 500 }}
                            onClick={() => {
                              const depCode = (lastObData.departure || '').match(/^([A-Z]{3})/)?.[1];
                              const depCity = depCode ? PICKER_CITIES.find(c => c.code === depCode) : null;
                              const depConflicts = depCity && depCity.city.toLowerCase() === city.toLowerCase();
                              const newObData = {
                                ...lastObData,
                                destination: city,
                                ...(depConflicts ? { departure: null } : {}),
                              };
                              setShowCityCorrection(false);
                              setMessages(prev => [...prev, { role: 'user', content: city }]);
                              submitTripQuery(newObData);
                            }}>
                            {city}
                          </button>
                        ))}
                    </div>
                  </div>
                )}

                {/* Inline plan cards — flights + itinerary */}
                {(hasStartedChat || messages.length > 0) && agentState.final_plan && !hasPlan && !nodeState.isLoading && (() => {
                  const budget = getBudgetBreakdown(agentState.final_plan, agentState.trip_context, travelerCount);
                  const backendOverBudget = Boolean(agentState?.over_budget);
                  const trips = budget.trips;
                  const itinerary = asArray(agentState.final_plan.itinerary);
                  const hotels = budget.hotels;
                  const activities = budget.activities;
                  if (trips.length === 0 && itinerary.length === 0 && hotels.length === 0) return null;
                  return (
                    <div className="fade-up" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                      {criticData && <CriticBadge data={criticData} dark={dark} t={t} />}
                      {/* Planner status chip — shown when status is non-trivial */}
                      {agentState.planner_status && agentState.planner_status !== 'ready' && agentState.planner_status !== '' && (
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <span style={{ fontSize: 10, fontWeight: 700, color: t.accent, background: `${t.accent}18`, borderRadius: 20, padding: '2px 10px', border: `1px solid ${t.accent}30`, textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                            {agentState.planner_status === 'timeout' ? 'Planner timed out' : agentState.planner_status}
                          </span>
                        </div>
                      )}
                      {trips.length > 0 && (
                        <div className="glass" style={{ padding: '18px 22px', cursor: 'pointer', transition: 'all 0.2s ease' }}
                          onClick={() => setActiveCard('fetch_flights')}
                          onMouseEnter={e => { e.currentTarget.style.borderColor = t.accent; e.currentTarget.style.transform = 'translateY(-1px)'; }}
                          onMouseLeave={e => { e.currentTarget.style.borderColor = ''; e.currentTarget.style.transform = ''; }}
                        >
                          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 14 }}>
                            <div style={{ background: t.accentGlow, padding: 8, borderRadius: 10, color: t.accent }}><Icons.Flight size={16} /></div>
                            <span style={{ fontWeight: 700, fontSize: 15, color: t.text }}>Flights</span>
                            <span style={{ marginLeft: 'auto', fontSize: 11, color: t.muted, fontWeight: 500 }}>tap for details →</span>
                          </div>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                            {trips.map((trip, i) => {
                              const route = getFlightRoute(trip, agentState.final_plan, agentState.trip_context);
                              const details = [trip.airline, trip.flight_number, trip.date, trip.duration].filter(Boolean).join(' · ');
                              return (
                                <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '10px 14px', background: dark ? 'rgba(255,255,255,0.03)' : 'rgba(0,0,0,0.02)', borderRadius: 10, border: `1px solid ${t.border}` }}>
                                  <span style={{ width: 24, height: 24, borderRadius: 8, background: t.accentGlow, color: t.accent, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}><Icons.Flight size={13} /></span>
                                  <div style={{ flex: 1 }}>
                                    <div style={{ fontSize: 14, fontWeight: 600, color: t.text }}>{route.origin} → {route.destination}</div>
                                    <div style={{ fontSize: 12, color: t.muted, marginTop: 2 }}>{details || 'Flight option'}</div>
                                  </div>
                                  {trip.price != null && <span style={{ fontSize: 14, fontWeight: 700, color: t.green }}>${typeof trip.price === 'number' ? trip.price.toLocaleString() : trip.price}</span>}
                                </div>
                              );
                            })}
                          </div>
                        </div>
                      )}
                      {/* ── Budget Breakdown ── */}
                      {(() => {
                        const { days, nights, flightCost, hotelCost, activitiesCost: actCost, total } = budget;
                        if (total < 1) return null;
                        const segs = [
                          { label: 'Flights', cost: flightCost, color: '#60a5fa' },
                          { label: `Hotels${days ? ` (${nights}n)` : ''}`, cost: hotelCost, color: '#f59e0b' },
                          { label: 'Activities', cost: actCost, color: '#10b981' },
                        ].filter(s => s.cost > 0);
                        return (
                          <div className="glass fade-up" style={{ padding: '18px 22px', border: `1px solid ${backendOverBudget ? t.red : t.border}` }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 14 }}>
                              <span style={{ width: 24, height: 24, borderRadius: 8, background: t.accentGlow, color: t.accent, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}><Icons.Wallet size={13} /></span>
                              <span style={{ fontWeight: 700, fontSize: 14, color: t.text }}>Budget Breakdown</span>
                              <span style={{ marginLeft: 'auto', fontWeight: 800, fontSize: 15, color: backendOverBudget ? t.red : t.accent }}>${total.toLocaleString()}</span>
                            </div>
                            {backendOverBudget && (
                              <div style={{ marginBottom: 12, padding: '9px 12px', borderRadius: 10, background: dark ? 'rgba(248,113,113,0.12)' : 'rgba(185,28,28,0.08)', color: t.red, border: `1px solid ${dark ? 'rgba(248,113,113,0.25)' : 'rgba(185,28,28,0.18)'}`, fontSize: 12.5, fontWeight: 700 }}>
                                Over budget by ${budget.overage.toLocaleString()} · budget ${budget.budget.toLocaleString()}
                              </div>
                            )}
                            {/* Bar */}
                            <div style={{ display: 'flex', borderRadius: 8, overflow: 'hidden', height: 10, gap: 2, marginBottom: 14 }}>
                              {segs.map(s => (
                                <div key={s.label} title={`${s.label}: $${s.cost.toLocaleString()}`} style={{ flex: s.cost / total, background: s.color, minWidth: 4, transition: 'flex 0.4s' }} />
                              ))}
                            </div>
                            {/* Legend */}
                            <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap' }}>
                              {segs.map(s => (
                                <div key={s.label} style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                                  <div style={{ width: 10, height: 10, borderRadius: 3, background: s.color, flexShrink: 0 }} />
                                  <span style={{ fontSize: 12, color: t.muted }}>{s.label}</span>
                                  <span style={{ fontSize: 12, fontWeight: 700, color: t.text }}>${s.cost.toLocaleString()}</span>
                                  <span style={{ fontSize: 11, color: t.muted }}>({Math.round((s.cost / total) * 100)}%)</span>
                                </div>
                              ))}
                            </div>
                          </div>
                        );
                      })()}

                      {!planBlocked && itinerary.length > 0 && (
                        <DayItinerary
                          itinerary={itinerary}
                          t={t}
                          dark={dark}
                          startMs={startMs}
                        />
                      )}
                      {itinerary.length === 0 && (hotels.length > 0 || activities.length > 0) && (
                        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                          {hotels.length > 0 && <span className="npill npill-done"><Icons.Bed size={12} /> {hotels.length} Hotels</span>}
                          {activities.length > 0 && <span className="npill npill-done"><Icons.Sparkle size={12} /> {activities.length} Activities</span>}
                          <button className="btn btn-outline" style={{ padding: '4px 12px', fontSize: 12, borderRadius: 20 }} onClick={() => setActiveCard('fetch_hotels')}>View Details</button>
                        </div>
                      )}
                    </div>
                  );
                })()}

                {/* ── Inline Map Card ── */}
                {(() => {
                  const coords = agentState?.web_enrichment?.coordinates || agentState?.final_plan?.web_enrichment?.coordinates;
                  const dest = agentState?.trip_context?.destination_city || agentState?.trip_context?.destination_country || '';
                  if (planBlocked || hasPlan || hitlPending || (!coords && !dest) || (!hasStartedChat && messages.length === 0)) return null;
                  const hotels = agentState?.final_plan?.hotels || [];
                  const acts = agentState?.final_plan?.activities || [];
                  const googleUrl = coords
                    ? `https://www.google.com/maps/search/${encodeURIComponent(dest)}/@${coords.lat},${coords.lng},14z`
                    : `https://www.google.com/maps/search/${encodeURIComponent(dest)}`;
                  return (
                    <div className="fade-up" style={{ borderRadius: 18, overflow: 'hidden', border: `1px solid ${t.border}`, background: t.surface, boxShadow: `0 4px 20px ${dark ? 'rgba(0,0,0,0.3)' : 'rgba(0,0,0,0.06)'}` }}>
                      <div style={{ padding: '12px 16px', display: 'flex', alignItems: 'center', gap: 8, borderBottom: `1px solid ${t.border}` }}>
                        <span style={{ width: 24, height: 24, borderRadius: 8, background: t.accentGlow, color: t.accent, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}><Icons.Pin size={13} /></span>
                        <span style={{ fontSize: 13.5, fontWeight: 700, color: t.text, flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{dest}</span>
                        <a href={googleUrl} target="_blank" rel="noopener noreferrer" style={{ fontSize: 11, color: t.accent, textDecoration: 'none', fontWeight: 600, padding: '4px 10px', borderRadius: 20, background: t.accentGlow, flexShrink: 0 }}>
                          Maps ↗
                        </a>
                        <button
                          onClick={() => setMapExpanded(true)}
                          title="Expand map"
                          style={{ padding: 6, borderRadius: 8, background: dark ? 'rgba(255,255,255,0.06)' : 'rgba(0,0,0,0.05)', border: 'none', cursor: 'pointer', color: t.muted, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}
                          onMouseEnter={e => { e.currentTarget.style.color = t.text; e.currentTarget.style.background = dark ? 'rgba(255,255,255,0.1)' : 'rgba(0,0,0,0.08)'; }}
                          onMouseLeave={e => { e.currentTarget.style.color = t.muted; e.currentTarget.style.background = dark ? 'rgba(255,255,255,0.06)' : 'rgba(0,0,0,0.05)'; }}
                        >
                          <Icons.Expand size={14} />
                        </button>
                      </div>
                      <div style={{ height: 340, cursor: 'crosshair' }}>
                        <TravelMap
                          coords={coords}
                          hotels={hotels}
                          activities={acts}
                          destinationCity={dest}
                          isDark={dark}
                        />
                      </div>
                    </div>
                  );
                })()}

                {/* HITL inline */}
                {(hasStartedChat || messages.length > 0) && hitlPending && (
                  <div className="glass fade-up" style={{ padding: '22px 24px', border: `2px solid ${t.accent}`, background: dark ? 'rgba(2, 132, 199, 0.08)' : 'rgba(2, 132, 199, 0.04)' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 12 }}>
                      <div style={{ background: t.accent, color: dark ? '#111622' : '#fff', padding: 7, borderRadius: 8, flexShrink: 0 }}><Icons.Check size={15} /></div>
                      <h3 style={{ fontSize: 15, fontWeight: 700, color: t.text, margin: 0, flex: 1 }}>Review your plan</h3>
                      {criticData?.score != null && (
                        <span style={{ padding: '3px 10px', borderRadius: 20, fontSize: 12, fontWeight: 700, background: `${scoreColor(criticData.score)}20`, color: scoreColor(criticData.score), border: `1px solid ${scoreColor(criticData.score)}38`, flexShrink: 0 }}>
                          ★ {criticData.score}/10
                        </span>
                      )}
                    </div>
                    <p style={{ color: t.muted, fontSize: 13.5, marginBottom: 16, lineHeight: 1.5 }}>Everything&apos;s mapped on the right. Approve to lock it in, or refine any detail.</p>
                    {agentState?.cache_status?.toLowerCase() === 'hit' && agentState?.cache_matched_query && (
                      <div style={{ marginBottom: 14, padding: '10px 14px', borderRadius: 10, background: dark ? 'rgba(16,185,129,0.1)' : 'rgba(16,185,129,0.12)', border: `1px solid ${t.green}`, color: t.text, fontSize: 13 }}>
                        <strong>Cache hit:</strong> {agentState.cache_matched_query}
                      </div>
                    )}
                    {!showUpdateInput ? (
                      <div style={{ display: 'flex', gap: 10 }}>
                        {!agentState?.over_budget && (
                          <button className="btn btn-green" onClick={() => handleHitl('approve')} style={{ flex: 1, padding: '11px', display:'flex', alignItems:'center', justifyContent:'center', gap:6 }} disabled={nodeState.isLoading}><Icons.Check size={13} /> Approve</button>
                        )}
                        <button className="btn btn-amber" onClick={() => setShowUpdateInput(true)} style={{ flex: 1, padding: '11px', display:'flex', alignItems:'center', justifyContent:'center', gap:6 }} disabled={nodeState.isLoading}><Icons.Pencil size={13} /> Refine</button>
                        <button className="btn btn-red" onClick={() => handleHitl('cancel')} style={{ flex: 1, padding: '11px', display:'flex', alignItems:'center', justifyContent:'center', gap:6 }} disabled={nodeState.isLoading}><Icons.X size={13} /> Cancel</button>
                      </div>
                    ) : (
                      <div className="fade-up">
                        <textarea className="form-input" placeholder="What would you like to change? (e.g. 'Switch to a 5-star hotel near the center')" value={feedback} onChange={e => setFeedback(e.target.value)} style={{ minHeight: '80px', resize: 'vertical', marginBottom: 12, background: t.surfaceHi }} autoFocus />
                        <div style={{ display: 'flex', gap: 10 }}>
                          <button className="btn btn-primary" onClick={() => handleHitl('reject')} style={{ flex: 1, padding: '11px' }} disabled={nodeState.isLoading || !feedback.trim()}>Submit Update</button>
                          <button className="btn btn-ghost" onClick={() => setShowUpdateInput(false)} style={{ padding: '11px 16px' }} disabled={nodeState.isLoading}>Back</button>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {/* Loading indicator */}
                {nodeState.isLoading && (
                  <div className="fade-up" style={{ padding: '18px 22px', background: t.surface, borderRadius: 16, border: `1px solid ${t.border}` }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13, fontWeight: 600, color: t.accent, marginBottom: 14 }}>
                      <Spinner /> Orchestrating your itinerary…
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                      {Object.keys(NODE_LABELS).filter(node => nodeState.active.includes(node) || nodeState.completed.includes(node)).map(node => {
                        const isActive = nodeState.active.includes(node);
                        const isDone = nodeState.completed.includes(node) && !isActive;
                        const { Icon, label } = NODE_LABELS[node];
                        const iconColor = isActive ? t.accent : isDone ? t.green : t.muted;
                        const bgColor   = isActive ? t.accentGlow : isDone ? (dark ? 'rgba(76,195,138,0.1)' : 'rgba(44,122,85,0.08)') : 'transparent';
                        return (
                          <div key={node} style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                            <div style={{ width: 22, height: 22, borderRadius: 6, display: 'flex', alignItems: 'center', justifyContent: 'center', background: bgColor, color: iconColor, flexShrink: 0 }}>
                              {isActive ? <Spinner /> : <Icon size={13} />}
                            </div>
                            <span style={{ fontSize: 13, fontWeight: isActive ? 600 : 400, color: isActive ? t.text : isDone ? t.text : t.muted }}>
                              {label}
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}

                {/* Another trip? prompt */}
                {showNextTrip && (
                  <div className="fade-up" style={{ padding: '20px 22px', background: t.surface, borderRadius: 18, border: `1px solid ${t.border}` }}>
                    <p style={{ fontSize: 14.5, color: t.text, marginBottom: 14, lineHeight: 1.6 }}>
                      Want to plan another trip?
                    </p>
                    <div style={{ display: 'flex', gap: 10 }}>
                      <button className="btn btn-primary" style={{ padding: '10px 22px', borderRadius: 20, fontSize: 13 }} onClick={handleNewPlan}>
                        Yes, let&apos;s go
                      </button>
                      <button className="btn btn-ghost" style={{ padding: '10px 22px', borderRadius: 20, fontSize: 13, border: `1px solid ${t.border}` }} onClick={() => setShowNextTrip(false)}>
                        No thanks
                      </button>
                    </div>
                  </div>
                )}

                <div ref={bottomRef} />
              </div>
            </div>

            {/* Chat input */}
            <div style={{ borderTop: `1px solid ${t.border}`, padding: '14px 24px', background: dark ? 'rgba(10, 15, 24, 0.6)' : 'rgba(250, 248, 245, 0.6)', backdropFilter: 'blur(20px)', flexShrink: 0 }}>
              <div style={{ maxWidth: 720, margin: '0 auto' }}>
                <form onSubmit={(!hasStartedChat && messages.length === 0 && obStep < ONBOARDING_STEPS.length) ? handleObSubmit : handleSend}>
                  <div className="input-wrap" style={{ borderRadius: 28, padding: '8px 8px 8px 20px', boxShadow: `0 2px 12px ${t.accentGlow}` }}>
                    <input
                      className="input-field"
                      type="text"
                      value={prompt}
                      onChange={e => setPrompt(e.target.value)}
                      disabled={nodeState.isLoading || obPending || (graphPaused && (hasStartedChat || messages.length > 0))}
                      placeholder={
                        nodeState.isLoading ? 'Marco is thinking… chat is locked until the answer is ready' :
                        obPending ? 'Thinking…' :
                        graphPaused && (hasStartedChat || messages.length > 0) ? 'Review the plan above before continuing…' :
                        agentState?.awaiting_user_clarification ? 'Reply to Marco\'s question above, or click one of the options…' :
                        (!hasStartedChat && messages.length === 0 && obStep < ONBOARDING_STEPS.length) ? (ONBOARDING_STEPS[obStep]?.placeholder || 'Type your answer...') :
                        'Ask anything about your trip...'
                      }
                    />
                    <button type="submit" className="btn btn-primary" disabled={nodeState.isLoading || obPending || (graphPaused && (hasStartedChat || messages.length > 0)) || !prompt.trim()} style={{ padding: '10px 14px', borderRadius: 20, minWidth: 44 }}>
                      {(nodeState.isLoading || obPending) ? <Spinner /> : <Icons.Send size={16} />}
                    </button>
                  </div>
                  {/* Vector 4: Cloudflare Turnstile — rendered only when a site key is configured. */}
                  {TURNSTILE_SITE_KEY && (
                    <div style={{ marginTop: 10, display: 'flex', justifyContent: 'center' }}>
                      <Turnstile
                        siteKey={TURNSTILE_SITE_KEY}
                        onSuccess={setCaptchaToken}
                        onExpire={() => setCaptchaToken(null)}
                        onError={() => setCaptchaToken(null)}
                        options={{ theme: dark ? 'dark' : 'light', size: 'flexible' }}
                      />
                    </div>
                  )}
                </form>
              </div>
            </div>
          </div>

          {/* ── Trip Canvas (right) — only when hasPlan ── */}
          {hasPlan && (() => {
            const budget      = getBudgetBreakdown(agentState.final_plan, agentState.trip_context, travelerCount);
            const itinerary   = asArray(agentState.final_plan.itinerary);
            const coords      = agentState?.web_enrichment?.coordinates || agentState?.final_plan?.web_enrichment?.coordinates;
            const dest        = agentState?.trip_context?.destination_city || agentState?.trip_context?.destination_country || '';
            const destCountry = agentState?.trip_context?.destination_country || '';
            // Guard: destination_city should be a short city/country name, not a long event string
            const cleanDest = dest.length > 50 ? (agentState?.final_plan?.trip_summary?.destination_city || dest.split(/[,|]/)[0].trim()) : dest;
            const destLabel   = [cleanDest, cleanDest !== destCountry ? destCountry : ''].filter(Boolean).join(', ');
            const airport     = agentState?.final_plan?.trip_summary?.origin_airport || agentState?.trip_context?.origin_airport || '';
            const overBudget  = Boolean(agentState?.over_budget);
            const score       = agentState?.critique_result?.score;
            const plan        = normalizePlan(agentState);
            const isJunkStr   = (s) => !s || /\(fallback\)|^unknown$/i.test(String(s).trim());
            const PANELS = [
              { key: 'overview',     label: 'Overview',        Icon: Icons.Compass  },
              { key: 'days',         label: 'Day plan',        Icon: Icons.Calendar },
              { key: 'flights',      label: 'Flights',         Icon: Icons.Flight   },
              { key: 'stay',         label: 'Stay',            Icon: Icons.Bed      },
              { key: 'budget',       label: 'Budget',          Icon: Icons.Wallet   },
              { key: 'around',       label: 'Getting around',  Icon: Icons.Train    },
              { key: 'restaurants',  label: 'Food',            Icon: Icons.Fork     },
              { key: 'events',       label: 'Events',          Icon: Icons.Sparkle  },
              { key: 'tips',         label: 'Tips',            Icon: Icons.Globe    },
            ];
            const hotel0 = budget.hotels[0];
            const firstTrip = budget.trips[0] || {};
            const firstRoute = budget.trips.length ? getFlightRoute(firstTrip, agentState.final_plan, agentState.trip_context) : null;
            const flightDetail = [firstTrip.airline, firstTrip.flight_number, firstTrip.duration].filter(Boolean).join(' · ') || 'Flight details ready';
            const preferenceText = firstPresent(
              agentState?.trip_context?.preferences,
              agentState?.trip_context?.interests,
              agentState?.trip_context?.travel_style,
              agentState?.final_plan?.trip_summary?.preferences,
            );
            const budgetDelta = budget.budget > 0 ? budget.budget - budget.total : 0;
            const budgetStatus = budget.budget > 0
              ? `${Math.abs(budgetDelta).toLocaleString()} ${budgetDelta >= 0 ? 'under budget' : 'over budget'}`
              : 'Budget estimate';
            const budgetStatusColor = budget.budget > 0 ? (budgetDelta >= 0 ? t.green : t.red) : t.accent;
            const highlights = itinerary
              .flatMap(day => asArray(day.items).map((item, idx) => ({ ...item, day: day.day, stopId: `d${String(day.day)}_i${idx}` })))
              .filter(item => ['activity', 'event', 'meal', 'checkin'].includes(item.type) && item.title)
              .map(item => ({
                title: item.title.replace(/^Check (in|out)\s+[—–-]\s*/i, '').trim(),
                day: item.day,
                stopId: item.stopId,
              }))
              .filter(item => item.title)
              .filter((item, index, arr) => arr.findIndex(other => other.title === item.title) === index)
              .slice(0, 6);

            return (
              <div className="fade-up" style={{
                flex: 1, display: isMobile && mobileView === 'chat' ? 'none' : 'flex', flexDirection: 'column',
                borderLeft: `1px solid ${t.border}`,
                background: dark ? 'rgba(10,15,24,0.45)' : 'rgba(250,248,245,0.45)',
                backdropFilter: 'blur(14px)',
                overflow: 'hidden', minWidth: 0,
              }}>
                {/* Canvas header */}
                <div style={{ padding: '16px 22px 0', flexShrink: 0 }}>
                  <div style={{ fontSize: 10, fontWeight: 700, letterSpacing: '0.12em', textTransform: 'uppercase', color: t.muted, marginBottom: 4 }}>Your Itinerary</div>
                  <div style={{ display: 'flex', alignItems: 'flex-end', justifyContent: 'space-between', gap: 12 }}>
                    <div>
                      <div style={{ fontSize: 26, fontWeight: 600, fontFamily: "'Newsreader', Georgia, serif", color: t.text, letterSpacing: '-0.02em', lineHeight: 1.15 }}>
                        {destLabel || 'Your Trip'}
                      </div>
                      {/* Context chips row */}
                      {(plan.weather || plan.liveEvents.length > 0 || plan.travelMonth || plan.travelStyle) && (
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 8 }}>
                          {plan.weather?.tempC != null && (
                            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, padding: '3px 10px', borderRadius: 20, fontSize: 11.5, fontWeight: 600, background: t.accentGlow, color: t.accent, border: `1px solid ${t.accent}20` }}>
                              <Icons.Thermo size={11} />{plan.weather.tempC}°C · {plan.weather.summary.split(/\./)[0] || ''}
                            </span>
                          )}
                          {plan.liveEvents.slice(0, 1).map((ev, i) => (
                            <span key={i} style={{ display: 'inline-flex', alignItems: 'center', gap: 4, padding: '3px 10px', borderRadius: 20, fontSize: 11.5, fontWeight: 600, background: t.goldSoft, color: t.gold, border: `1px solid ${t.gold}25` }}>
                              <Icons.Sparkle size={11} />{ev.replace(/^[-*]\s*/, '').slice(0, 40)}
                            </span>
                          ))}
                          {plan.travelStyle && !isJunkStr(plan.travelStyle) && (
                            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, padding: '3px 10px', borderRadius: 20, fontSize: 11.5, fontWeight: 500, background: t.surface, color: t.muted, border: `1px solid ${t.border}` }}>
                              {plan.travelStyle}
                            </span>
                          )}
                        </div>
                      )}
                    </div>
                    <div style={{ display: 'flex', gap: 16, flexShrink: 0, paddingBottom: 4 }}>
                      {(() => {
                        const travelDates = (startMs && endMs)
                          ? fmtDateRange(startMs, endMs)
                          : (agentState?.trip_context?.travel_dates || agentState?.trip_context?.travel_date_range || agentState?.trip_context?.dates);
                        const daysLabel = travelDates || (budget.nights > 0 ? `${budget.nights} nights` : budget.days > 0 ? `${budget.days} days` : null);
                        if (!daysLabel) return null;
                        return (
                          <div style={{ textAlign: 'right' }}>
                            <div style={{ fontSize: 10, fontWeight: 700, color: t.muted, letterSpacing: '0.1em', textTransform: 'uppercase', marginBottom: 3 }}>Dates</div>
                            <button
                              onClick={() => {
                                setDraftStart(startMs || null);
                                setDraftEnd(endMs || null);
                                const base = startMs ? new Date(startMs) : new Date();
                                const now = new Date();
                                // Don't open calendar on a past month — clamp to today
                                const calBase = base < now ? now : base;
                                setCalY(calBase.getFullYear()); setCalM(calBase.getMonth());
                                setDatePopover(true);
                              }}
                              title="Change dates — replans your trip"
                              style={{ background: 'none', border: `1px solid ${t.border}`, borderRadius: 8, padding: '3px 9px', cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: 5, color: t.text, fontFamily: 'inherit', fontSize: 13, fontWeight: 700, whiteSpace: 'nowrap', transition: 'all 0.15s' }}
                              onMouseEnter={e => { e.currentTarget.style.borderColor = t.accent; e.currentTarget.style.background = t.accentGlow; }}
                              onMouseLeave={e => { e.currentTarget.style.borderColor = t.border; e.currentTarget.style.background = 'none'; }}
                            >
                              <Icons.Calendar size={11} /> {daysLabel} ▾
                            </button>
                          </div>
                        );
                      })()}
                      {(() => {
                        const selH = plan.hotels[selectedHotelIdx];
                        const selHotelCost = selH && selH.pricePerNight && budget.nights ? selH.pricePerNight * budget.nights : budget.hotelCost;
                        const sortedFlights = [...plan.flights].sort((a, b) => (a.price ?? Infinity) - (b.price ?? Infinity));
                        const selF = sortedFlights[selectedFlightIdx];
                        const selFlightCost = selF?.price ? selF.price * (travelerCount || 1) : budget.flightCost;
                        const dynamicTotal = selFlightCost + selHotelCost + budget.activitiesCost;
                        const displayTotal = dynamicTotal > 0 ? dynamicTotal : budget.total;
                        return displayTotal > 0 ? <div style={{ textAlign: 'right' }}><div style={{ fontSize: 10, fontWeight: 700, color: t.muted, letterSpacing: '0.1em', textTransform: 'uppercase' }}>Total</div><div style={{ fontSize: 14, fontWeight: 700, color: t.accent }}>${displayTotal.toLocaleString()}</div></div> : null;
                      })()}
                    </div>
                  </div>

                  {/* Segmented switcher — horizontally scrollable, drag-hint gradient on right */}
                  <div style={{ position: 'relative', marginTop: 14 }}>
                    <div className="no-scrollbar" style={{ display: 'flex', gap: 0, borderBottom: `1px solid ${t.border}`, overflowX: 'auto', WebkitOverflowScrolling: 'touch' }}>
                      {PANELS.map(({ key, label, Icon }) => {
                        const active = panel === key;
                        return (
                          <button key={key} onClick={() => setPanel(key)} style={{
                            display: 'flex', alignItems: 'center', gap: 5, padding: '8px 14px',
                            border: 'none', background: 'transparent', cursor: 'pointer', fontFamily: 'inherit',
                            fontSize: 12.5, fontWeight: active ? 700 : 500,
                            color: active ? t.accent : t.muted,
                            borderBottom: active ? `2px solid ${t.accent}` : '2px solid transparent',
                            marginBottom: -1, transition: 'all 0.15s', flexShrink: 0, whiteSpace: 'nowrap',
                          }}>
                            <Icon size={13} />
                            {label}
                          </button>
                        );
                      })}
                    </div>
                    {/* Fade indicating more tabs to the right */}
                    <div style={{
                      position: 'absolute', right: 0, top: 0, bottom: 1, width: 36, pointerEvents: 'none',
                      background: `linear-gradient(to left, ${dark ? 'rgba(10,15,24,0.92)' : 'rgba(250,248,245,0.92)'} 20%, transparent)`,
                    }} />
                  </div>
                </div>

                {/* Visa callout */}
                {(plan.visaRequired || plan.visaNotRequired) && plan.visaText && (
                  <div style={{ padding: '8px 22px', borderBottom: `1px solid ${t.border}`, flexShrink: 0 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 9, padding: '9px 14px', borderRadius: 10,
                      background: plan.visaRequired
                        ? (dark ? 'rgba(214,160,98,0.10)' : 'rgba(169,113,47,0.08)')
                        : (dark ? 'rgba(76,195,138,0.08)' : 'rgba(44,122,85,0.07)'),
                      border: `1px solid ${plan.visaRequired ? t.gold : t.green}40`,
                    }}>
                      <Icons.Shield size={14} style={{ color: plan.visaRequired ? t.gold : t.green, flexShrink: 0 }} />
                      <span style={{ fontSize: 12.5, color: plan.visaRequired ? t.gold : t.green, fontWeight: 700, flexShrink: 0 }}>
                        {plan.visaRequired ? 'Visa required' : 'No visa required'}
                      </span>
                      <span style={{ fontSize: 12, color: t.muted, flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{plan.visaText}</span>
                      {agentState?.final_plan?.used_web_source && (
                        <span style={{ fontSize: 10, fontWeight: 700, color: '#818cf8', padding: '2px 7px', borderRadius: 20, background: dark ? 'rgba(99,102,241,0.14)' : 'rgba(99,102,241,0.09)', border: '1px solid rgba(99,102,241,0.28)', flexShrink: 0 }}>Web</span>
                      )}
                      {plan.visaUrl && (
                        <a href={plan.visaUrl} target="_blank" rel="noopener noreferrer" onClick={e => e.stopPropagation()} style={{ fontSize: 11.5, fontWeight: 700, color: t.gold, textDecoration: 'none', whiteSpace: 'nowrap', padding: '4px 10px', borderRadius: 999, border: `1px solid ${t.gold}50`, flexShrink: 0 }}>
                          Apply →
                        </a>
                      )}
                    </div>
                  </div>
                )}

                {/* Map + active panel */}
                <div style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
                  {/* Map */}
                  <div style={{ flex: '0 0 45%', minHeight: 200, borderBottom: `1px solid ${t.border}`, position: 'relative' }}>
                    <TravelMap
                      itinerary={itinerary}
                      coords={coords}
                      hotels={budget.hotels}
                      activities={budget.activities}
                      destinationCity={cleanDest}
                      panel={panel}
                      activeDay={activeDay}
                      isDark={dark}
                      hoverStop={hoverStop}
                      selectedStop={selectedStop}
                      onHoverStop={setHoverStop}
                      onSelectStop={setSelectedStop}
                      onMappedStops={handleMappedStops}
                      tourControlRef={tourRef}
                      onPlayingChange={setTourPlaying}
                    />
                  </div>

                  {/* Panel content */}
                  <div style={{ flex: 1, overflowY: 'auto', padding: '16px 20px' }}>

                    {/* OVERVIEW */}
                    {panel === 'overview' && (
                      <div className="fade-up" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                        {/* Stat tiles */}
                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                          {[
                            {
                              label: 'Route',
                              value: firstRoute ? `${firstRoute.origin} → ${firstRoute.destination}` : [airport, dest].filter(Boolean).join(' → ') || dest,
                              detail: budget.trips.length ? flightDetail : 'Route planned',
                              Icon: Icons.Flight,
                            },
                            {
                              label: 'Nights',
                              value: budget.nights > 0 ? `${budget.nights} nights` : '—',
                              detail: hotel0?.area || hotel0?.name || 'Stay plan ready',
                              Icon: Icons.Bed,
                            },
                            {
                              label: 'Travelers',
                              value: travelerCount,
                              detail: preferenceText || 'Personalized itinerary',
                              Icon: Icons.Compass,
                            },
                            score != null ? {
                              label: 'Quality',
                              value: `${score}/10`,
                              detail: score >= 8 ? 'Ready to approve' : 'Review suggested',
                              Icon: Icons.Sparkle,
                              color: scoreColor(score),
                            } : null,
                          ].filter(Boolean).map(({ label, value, detail, Icon, color }) => (
                            <div key={label} style={{ padding: '12px 14px', borderRadius: 12, border: `1px solid ${t.border}`, background: t.surface }}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 4 }}>
                                <Icon size={13} style={{ color: color || t.muted }} />
                                <span style={{ fontSize: 10, fontWeight: 700, color: t.muted, letterSpacing: '0.1em', textTransform: 'uppercase' }}>{label}</span>
                              </div>
                              <div style={{ fontSize: 14, fontWeight: 700, color: color || t.text }}>{value}</div>
                              <div style={{ fontSize: 11.5, color: t.muted, marginTop: 3, lineHeight: 1.35, whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>{detail}</div>
                            </div>
                          ))}
                        </div>
                        {/* Budget bar */}
                        {budget.total > 0 && (() => {
                          const segs = [
                            { label: 'Flights', cost: budget.flightCost, color: '#0d6e87' },
                            { label: 'Stay',    cost: budget.hotelCost,  color: '#a9712f' },
                            { label: 'Explore', cost: budget.activitiesCost, color: '#2c7a55' },
                          ].filter(s => s.cost > 0);
                          return (
                            <div style={{ padding: '14px 16px', borderRadius: 12, border: `1px solid ${overBudget ? t.red : t.border}`, background: t.surface }}>
                              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                                <span style={{ fontSize: 12, fontWeight: 700, color: t.text }}>Budget used</span>
                                <span style={{ fontSize: 12.5, fontWeight: 800, color: budgetStatusColor }}>{budget.budget > 0 ? `$${budgetStatus}` : budgetStatus}</span>
                              </div>
                              <div style={{ display: 'flex', borderRadius: 6, overflow: 'hidden', height: 8, gap: 2, marginBottom: 8, background: dark ? 'rgba(255,255,255,0.06)' : 'rgba(74,62,48,0.07)' }}>
                                {segs.map(s => <div key={s.label} style={{ flex: s.cost / budget.total, background: s.color, minWidth: 4 }} />)}
                              </div>
                              <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12, marginBottom: 10, fontSize: 11, color: t.muted }}>
                                <span>Planned ${budget.total.toLocaleString()}</span>
                                {budget.budget > 0 && <span>Budget ${budget.budget.toLocaleString()}</span>}
                              </div>
                              <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
                                {segs.map(s => (
                                  <span key={s.label} style={{ display: 'flex', alignItems: 'center', gap: 5, fontSize: 11, color: t.muted }}>
                                    <span style={{ width: 8, height: 8, borderRadius: '50%', background: s.color, display: 'inline-block' }} />
                                    {s.label}
                                  </span>
                                ))}
                              </div>
                            </div>
                          );
                        })()}
                        {highlights.length > 0 && (
                          <div style={{ padding: '14px 16px', borderRadius: 12, border: `1px solid ${t.border}`, background: t.surface }}>
                            <div style={{ fontSize: 10, fontWeight: 700, color: t.muted, letterSpacing: '0.12em', textTransform: 'uppercase', marginBottom: 10 }}>Highlights</div>
                            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                              {highlights.map(highlight => (
                                <button
                                  key={`${highlight.day}-${highlight.stopId}-${highlight.title}`}
                                  type="button"
                                  onClick={() => {
                                    setPanel('days');
                                    setActiveDay(highlight.day);
                                    setHoverStop(null);
                                    setSelectedStop(highlight.stopId);
                                  }}
                                  style={{ display: 'inline-flex', alignItems: 'center', gap: 6, padding: '6px 10px', borderRadius: 20, background: t.accentGlow, border: `1px solid ${t.border}`, color: t.text, fontSize: 12, fontWeight: 600, fontFamily: 'inherit', cursor: 'pointer' }}
                                >
                                  <Icons.Sparkle size={11} />
                                  {highlight.title}
                                </button>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    )}

                    {/* DAY PLAN */}
                    {panel === 'days' && (
                      <div className="fade-up" style={{ height: '100%' }}>
                        <DayItinerary
                          itinerary={itinerary}
                          t={t} dark={dark}
                          startMs={startMs}
                          activeDay={activeDay}
                          onDayChange={day => { setActiveDay(day); setSelectedStop(null); }}
                          hoverStop={hoverStop} selectedStop={selectedStop}
                          onHoverStop={setHoverStop}
                          onSelectStop={id => { setSelectedStop(prev => prev === id ? null : id); }}
                          mappedStops={mappedStops}
                          playing={tourPlaying}
                          onPlayTour={() => tourPlaying ? tourRef.current?.stop?.() : tourRef.current?.start?.()}
                        />
                      </div>
                    )}

                    {/* FLIGHTS */}
                    {panel === 'flights' && (
                      <div className="fade-up" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                        {/* Header */}
                        <div style={{ marginBottom: 4 }}>
                          <div style={{ fontSize: 20, fontWeight: 700, color: t.text, fontFamily: "'Newsreader', Georgia, serif" }}>Flights</div>
                          {plan.flights.length > 0 && (() => {
                            const firstRoute = getFlightRoute(budget.trips[0] || {}, agentState.final_plan, agentState.trip_context);
                            const routeStr = firstRoute.origin !== 'Origin' ? `${firstRoute.origin} → ${firstRoute.destination}` : '';
                            return <div style={{ fontSize: 12, color: t.muted, marginTop: 2 }}>{[routeStr, 'per traveler', 'live prices, cheapest first'].filter(Boolean).join(' · ')}</div>;
                          })()}
                        </div>
                        {plan.flights.length === 0 && (
                          <div style={{ color: t.muted, fontSize: 13, textAlign: 'center', padding: 20 }}>No flight data available.</div>
                        )}
                        {[...plan.flights].sort((a, b) => (a.price ?? Infinity) - (b.price ?? Infinity)).map((fl, i) => {
                          const isSelected = i === selectedFlightIdx;
                          const stopsLabel = (fl.stops === 0 || fl.stops === '0' || !fl.stops) ? 'Nonstop' : `${fl.stops} stop${Number(fl.stops) > 1 ? 's' : ''}`;
                          const via = fl.via || fl.stop_airport || fl.stopAirport;
                          const bookUrl = fl.bookingUrl || buildFlightBookingUrl(fl, plan.originAirport || '', cleanDest);
                          return (
                            <div
                              key={i}
                              onClick={() => setSelectedFlightIdx(i)}
                              style={{
                                display: 'flex', alignItems: 'center', gap: 12,
                                padding: '13px 15px', borderRadius: 14,
                                border: `1.5px solid ${isSelected ? t.accent : t.border}`,
                                background: isSelected ? (dark ? 'rgba(13,110,135,0.09)' : 'rgba(13,110,135,0.04)') : t.surface,
                                cursor: 'pointer', transition: 'all 0.15s',
                              }}
                            >
                              {/* Airplane icon */}
                              <div style={{
                                width: 38, height: 38, borderRadius: '50%', flexShrink: 0,
                                background: dark ? 'rgba(255,255,255,0.07)' : 'rgba(74,62,48,0.06)',
                                display: 'flex', alignItems: 'center', justifyContent: 'center',
                                color: isSelected ? t.accent : t.muted,
                              }}>
                                <Icons.Flight size={17} />
                              </div>
                              {/* Info */}
                              <div style={{ flex: 1, minWidth: 0 }}>
                                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginBottom: 2 }}>
                                  <span style={{ fontSize: 14, fontWeight: 700, color: t.text }}>{fl.airline || 'Flight'}</span>
                                  {fl.isCheapest && <span style={{ padding: '2px 7px', borderRadius: 20, fontSize: 10, fontWeight: 700, background: dark ? 'rgba(76,195,138,0.12)' : 'rgba(44,122,85,0.09)', color: t.green, border: `1px solid ${t.green}35` }}>BEST PRICE</span>}
                                  {fl.isFastest && <span style={{ padding: '2px 7px', borderRadius: 20, fontSize: 10, fontWeight: 700, background: t.accentGlow, color: t.accent, border: `1px solid ${t.accent}35` }}>FASTEST</span>}
                                </div>
                                <div style={{ fontSize: 12, color: t.muted }}>
                                  {[fl.duration, stopsLabel, via].filter(Boolean).join(' · ')}
                                </div>
                              </div>
                              {/* Price + Book */}
                              <div style={{ textAlign: 'right', flexShrink: 0 }}>
                                {fl.price != null && (
                                  <>
                                    <div style={{ fontSize: 17, fontWeight: 800, color: isSelected ? t.green : t.text }}>${fl.price.toLocaleString()}</div>
                                    <div style={{ fontSize: 10, color: t.muted, marginBottom: 6 }}>per person</div>
                                  </>
                                )}
                                <a
                                  href={bookUrl}
                                  target="_blank" rel="noopener noreferrer"
                                  onClick={e => e.stopPropagation()}
                                  style={{
                                    fontSize: 11.5, fontWeight: 700, textDecoration: 'none',
                                    padding: '5px 12px', borderRadius: 999, display: 'inline-block',
                                    ...(isSelected
                                      ? { background: t.accent, color: '#fff', border: 'none' }
                                      : { background: 'transparent', color: t.text, border: `1.5px solid ${t.border}` }),
                                  }}
                                >
                                  Book ↗
                                </a>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}

                    {/* STAY */}
                    {panel === 'stay' && (
                      <div className="fade-up" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                        {/* Header */}
                        <div>
                          <div style={{ fontSize: 20, fontWeight: 700, color: t.text, fontFamily: "'Newsreader', Georgia, serif" }}>Where you'll stay</div>
                          {plan.hotels.length > 0 && budget.nights > 0 && (
                            <div style={{ fontSize: 12, color: t.muted, marginTop: 2 }}>{budget.nights} nights · pick one to set your budget</div>
                          )}
                        </div>
                        {!plan.hotels.length && (
                          <div style={{ color: t.muted, fontSize: 13, textAlign: 'center', padding: 20 }}>No hotel data available.</div>
                        )}
                        {/* 2-column grid */}
                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
                          {plan.hotels.map((hotel, i) => {
                            const isSelected = i === selectedHotelIdx;
                            const pricePerNight = hotel.pricePerNight;
                            const total = pricePerNight && budget.nights ? pricePerNight * budget.nights : getHotelTotal(hotel, budget.nights);
                            const stars = hotel.stars ? Math.min(Math.round(hotel.stars), 5) : null;
                            const bookUrl = hotel.bookingUrl || buildHotelBookingUrl(hotel, cleanDest, agentState.trip_context || {});
                            return (
                              <div
                                key={`${hotel.name || 'hotel'}-${i}`}
                                onClick={() => { setSelectedHotelIdx(i); setActiveCard(null); }}
                                style={{
                                  borderRadius: 14, border: `1.5px solid ${isSelected ? t.accent : t.border}`,
                                  background: t.surface, cursor: 'pointer', overflow: 'hidden',
                                  transition: 'border-color 0.15s',
                                }}
                              >
                                {/* Photo placeholder */}
                                <div style={{
                                  height: 76,
                                  background: `repeating-linear-gradient(45deg, ${dark ? 'rgba(255,255,255,0.04)' : 'rgba(74,62,48,0.07)'} 0, ${dark ? 'rgba(255,255,255,0.04)' : 'rgba(74,62,48,0.07)'} 1px, transparent 0, transparent 50%)`,
                                  backgroundSize: '8px 8px',
                                  backgroundColor: dark ? 'rgba(20,26,38,0.6)' : 'rgba(244,238,230,0.7)',
                                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                                }}>
                                  <span style={{ fontSize: 10, color: t.muted, opacity: 0.6 }}>{hotel.name} photo</span>
                                </div>
                                {/* Body */}
                                <div style={{ padding: '12px 13px' }}>
                                  {/* Name + check */}
                                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 5, gap: 6 }}>
                                    <div style={{ fontSize: 13, fontWeight: 700, color: t.text, lineHeight: 1.3 }}>
                                      {hotel.name || `Hotel ${i + 1}`}
                                    </div>
                                    {isSelected && (
                                      <div style={{ width: 18, height: 18, borderRadius: '50%', background: t.accent, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
                                        <span style={{ color: '#fff', fontSize: 10, lineHeight: 1 }}>✓</span>
                                      </div>
                                    )}
                                  </div>
                                  {/* Location */}
                                  {hotel.area && (
                                    <div style={{ display: 'flex', alignItems: 'center', gap: 3, fontSize: 11, color: t.muted, marginBottom: 5 }}>
                                      <Icons.Pin size={10} /> {hotel.area}
                                    </div>
                                  )}
                                  {/* Stars */}
                                  {stars && (
                                    <div style={{ fontSize: 11, color: t.gold, marginBottom: 7, letterSpacing: 1 }}>
                                      {'★'.repeat(stars)}{'☆'.repeat(5 - stars)}
                                    </div>
                                  )}
                                  {/* Price */}
                                  {pricePerNight > 0 && (
                                    <div style={{ marginBottom: 2 }}>
                                      <span style={{ fontSize: 17, fontWeight: 700, color: t.text }}>${pricePerNight.toLocaleString()}</span>
                                      <span style={{ fontSize: 11, color: t.muted }}> / night</span>
                                    </div>
                                  )}
                                  {total > 0 && budget.nights > 0 && (
                                    <div style={{ fontSize: 11, color: t.muted, marginBottom: 10 }}>
                                      ${total.toLocaleString()} for {budget.nights} nights
                                    </div>
                                  )}
                                  {/* Book button */}
                                  <a
                                    href={bookUrl}
                                    target="_blank" rel="noopener noreferrer"
                                    onClick={e => e.stopPropagation()}
                                    style={{
                                      display: 'block', textAlign: 'center', padding: '7px 0',
                                      borderRadius: 8, border: `1.5px solid ${t.border}`,
                                      fontSize: 11, fontWeight: 600, color: t.text, textDecoration: 'none',
                                    }}
                                  >
                                    Book on Booking.com ↗
                                  </a>
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}

                    {/* BUDGET */}
                    {panel === 'budget' && (() => {
                      const selectedHotel = plan.hotels[selectedHotelIdx];
                      const selectedHotelCost = selectedHotel && selectedHotel.pricePerNight && budget.nights
                        ? selectedHotel.pricePerNight * budget.nights
                        : budget.hotelCost;
                      const sortedFlights = [...plan.flights].sort((a, b) => (a.price ?? Infinity) - (b.price ?? Infinity));
                      const selectedFlight = sortedFlights[selectedFlightIdx];
                      const selectedFlightCost = selectedFlight?.price ? selectedFlight.price * (travelerCount || 1) : budget.flightCost;
                      // Live total recalcs whenever the user picks a different flight or hotel
                      const liveTotal = selectedFlightCost + selectedHotelCost + budget.activitiesCost;
                      const displayTotal = liveTotal > 0 ? liveTotal : budget.total;
                      const segs = [
                        { label: selectedFlight ? `${selectedFlight.airline || 'Flight'} · ${travelerCount || 1}p` : 'Flights', cost: selectedFlightCost, color: '#0d6e87' },
                        { label: selectedHotel ? `${selectedHotel.name} · ${budget.nights}n` : `Stay · ${budget.nights} nights`, cost: selectedHotelCost, color: '#a9712f' },
                        { label: 'Experiences', cost: budget.activitiesCost, color: '#2c7a55' },
                      ].filter(s => s.cost > 0);
                      const totalForBar = segs.reduce((sum, s) => sum + s.cost, 0) || 1;
                      const liveDelta = budget.budget > 0 ? budget.budget - displayTotal : 0;
                      const isUnder = budget.budget > 0 && liveDelta > 0;
                      const isOver  = budget.budget > 0 && liveDelta < 0;
                      return (
                        <div className="fade-up" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                          {/* Live total header */}
                          <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between' }}>
                            <div>
                              <span style={{ fontSize: 13, fontWeight: 600, color: t.muted }}>Estimated total</span>
                              {(plan.hotels.length > 1 || plan.flights.length > 1) && (
                                <div style={{ fontSize: 11, color: t.muted, marginTop: 2 }}>Updates when you pick a flight or hotel</div>
                              )}
                            </div>
                            <div style={{ textAlign: 'right' }}>
                              <span style={{ fontSize: 28, fontWeight: 700, color: isOver ? t.red : t.text, letterSpacing: '-0.02em' }}>${displayTotal.toLocaleString()}</span>
                              {budget.budget > 0 && (
                                <div style={{ fontSize: 11, color: isOver ? t.red : t.green, fontWeight: 600, marginTop: 2 }}>
                                  {isOver ? `$${Math.abs(liveDelta).toLocaleString()} over` : `$${liveDelta.toLocaleString()} left`} of ${budget.budget.toLocaleString()}
                                </div>
                              )}
                            </div>
                          </div>
                          {/* Segmented bar */}
                          {segs.length > 0 && (
                            <div style={{ display: 'flex', borderRadius: 10, overflow: 'hidden', height: 14, gap: 0 }}>
                              {segs.map((s, si) => (
                                <div key={s.label} title={s.label} style={{ flex: s.cost / totalForBar, background: s.color, minWidth: 6, borderRadius: si === 0 ? '10px 0 0 10px' : si === segs.length - 1 ? '0 10px 10px 0' : 0 }} />
                              ))}
                              {/* Over-budget overage bar */}
                              {isOver && budget.budget > 0 && (
                                <div title="Over budget" style={{ flex: Math.abs(liveDelta) / totalForBar, background: '#e07a60', minWidth: 4, borderRadius: '0 10px 10px 0', opacity: 0.7 }} />
                              )}
                            </div>
                          )}
                          {/* Legend */}
                          {segs.length > 0 && (
                            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                              {segs.map(s => (
                                <div key={s.label} style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                                  <span style={{ width: 10, height: 10, borderRadius: '50%', background: s.color, flexShrink: 0 }} />
                                  <span style={{ flex: 1, fontSize: 13, color: t.muted }}>{s.label}</span>
                                  <span style={{ fontSize: 14, fontWeight: 700, color: t.text }}>${s.cost.toLocaleString()}</span>
                                  <span style={{ fontSize: 11.5, color: t.muted, minWidth: 36, textAlign: 'right' }}>{Math.round(s.cost / totalForBar * 100)}%</span>
                                </div>
                              ))}
                            </div>
                          )}
                          {/* Under / over budget callout */}
                          {(isUnder || isOver) && (
                            <div style={{
                              display: 'flex', alignItems: 'flex-start', gap: 12, padding: '14px 16px',
                              borderRadius: 12, border: `1px solid ${isUnder ? t.green : t.red}40`,
                              background: isUnder ? (dark ? 'rgba(76,195,138,0.08)' : 'rgba(44,122,85,0.07)') : (dark ? 'rgba(224,122,96,0.08)' : 'rgba(176,74,48,0.06)'),
                            }}>
                              <div style={{ width: 28, height: 28, borderRadius: 8, background: isUnder ? t.green : t.red, color: '#fff', display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
                                <Icons.Check size={14} />
                              </div>
                              <div>
                                <div style={{ fontSize: 13.5, fontWeight: 700, color: isUnder ? t.green : t.red, marginBottom: 2 }}>
                                  ${Math.abs(liveDelta).toLocaleString()} {isUnder ? 'under your budget' : 'over your budget'}
                                </div>
                                <div style={{ fontSize: 12, color: t.muted, lineHeight: 1.4 }}>
                                  {isUnder ? 'Room for an extra experience or a nicer dinner.' : `Budget: $${budget.budget.toLocaleString()} · Planned: $${displayTotal.toLocaleString()}`}
                                </div>
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })()}

                    {/* GETTING AROUND */}
                    {panel === 'around' && (
                      <div className="fade-up" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                        {/* Point-to-point routes */}
                        {plan.pointToPoint.length > 0 && (
                          <div>
                            <div style={{ fontSize: 11, fontWeight: 700, letterSpacing: '0.08em', color: t.muted, textTransform: 'uppercase', marginBottom: 10 }}>Routes</div>
                            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                              {plan.pointToPoint.map((route, i) => (
                                <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '12px 14px', borderRadius: 12, border: `1px solid ${t.border}`, background: t.surface }}>
                                  <div style={{ width: 32, height: 32, borderRadius: 9, background: t.accentGlow, color: t.accent, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
                                    <Icons.Train size={14} />
                                  </div>
                                  <div style={{ flex: 1, minWidth: 0 }}>
                                    <div style={{ fontSize: 13.5, fontWeight: 600, color: t.text, marginBottom: 2 }}>
                                      {route.from} → {route.to}
                                    </div>
                                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                                      {route.mode && <span style={{ fontSize: 11.5, color: t.muted }}>{route.mode}</span>}
                                      {route.duration && <span style={{ fontSize: 11.5, color: t.muted }}>· {route.duration}</span>}
                                      {route.cost && <span style={{ fontSize: 11.5, color: t.gold, fontWeight: 600 }}>· {route.cost}</span>}
                                    </div>
                                  </div>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                        {/* Local transport */}
                        {plan.localTransport.length > 0 && (
                          <div>
                            <div style={{ fontSize: 11, fontWeight: 700, letterSpacing: '0.08em', color: t.muted, textTransform: 'uppercase', marginBottom: 10 }}>Local Transport</div>
                            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                              {plan.localTransport.map((item, i) => (
                                <div key={i} style={{ display: 'flex', alignItems: 'flex-start', gap: 12, padding: '12px 14px', borderRadius: 12, border: `1px solid ${t.border}`, background: t.surface }}>
                                  <div style={{ width: 28, height: 28, borderRadius: 8, background: dark ? 'rgba(255,255,255,0.07)' : 'rgba(0,0,0,0.05)', color: t.muted, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0, marginTop: 1 }}>
                                    <Icons.Globe size={13} />
                                  </div>
                                  <div style={{ flex: 1, fontSize: 13.5, color: t.text, lineHeight: 1.45 }}>
                                    {typeof item === 'string' ? item : item.description || item.type || JSON.stringify(item)}
                                  </div>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                        {/* Airport transfers */}
                        {plan.airportTransfers && plan.airportTransfers.length > 0 && (
                          <div>
                            <div style={{ fontSize: 11, fontWeight: 700, letterSpacing: '0.08em', color: t.muted, textTransform: 'uppercase', marginBottom: 10 }}>Airport Transfers</div>
                            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                              {plan.airportTransfers.map((t2, i) => (
                                <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '12px 14px', borderRadius: 12, border: `1px solid ${t.border}`, background: t.surface }}>
                                  <div style={{ width: 32, height: 32, borderRadius: 9, background: dark ? 'rgba(255,255,255,0.07)' : 'rgba(0,0,0,0.05)', color: t.muted, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
                                    <Icons.Flight size={14} />
                                  </div>
                                  <div style={{ flex: 1, minWidth: 0 }}>
                                    <div style={{ fontSize: 13.5, fontWeight: 600, color: t.text, marginBottom: 2 }}>{t2.method}</div>
                                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                                      {t2.durationMin && <span style={{ fontSize: 11.5, color: t.muted }}>{t2.durationMin} min</span>}
                                      {t2.cost > 0 && <span style={{ fontSize: 11.5, color: t.gold, fontWeight: 600 }}>${t2.cost}</span>}
                                    </div>
                                  </div>
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                        {!plan.pointToPoint.length && !plan.localTransport.length && !(plan.airportTransfers && plan.airportTransfers.length) && (
                          <div style={{ color: t.muted, fontSize: 13, textAlign: 'center', padding: 20 }}>No transport data available.</div>
                        )}
                      </div>
                    )}

                    {/* RESTAURANTS */}
                    {panel === 'restaurants' && (
                      <div className="fade-up" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                        {!plan.restaurants || !plan.restaurants.length ? (
                          <div style={{ color: t.muted, fontSize: 13, textAlign: 'center', padding: 20 }}>No restaurant data available.</div>
                        ) : plan.restaurants.map((r, i) => (
                          <div key={i} style={{
                            padding: '12px 16px', borderRadius: 14, border: `1px solid ${t.border}`, background: t.surface,
                            display: 'flex', alignItems: 'center', gap: 14,
                            transition: 'border-color 0.12s', cursor: r.bookingUrl ? 'pointer' : 'default',
                          }}
                          onMouseEnter={e => { e.currentTarget.style.borderColor = t.accent; }}
                          onMouseLeave={e => { e.currentTarget.style.borderColor = t.border; }}
                          >
                            <div style={{ width: 40, height: 40, borderRadius: 10, background: dark ? 'rgba(176,74,48,0.18)' : 'rgba(176,74,48,0.08)', color: '#b04a30', display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
                              <Icons.Fork size={16} />
                            </div>
                            <div style={{ flex: 1, minWidth: 0 }}>
                              <div style={{ fontSize: 14, fontWeight: 700, color: t.text, marginBottom: 2 }}>{r.name}</div>
                              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                                {r.cuisine && <span style={{ fontSize: 12, color: t.muted }}>{r.cuisine}</span>}
                                {r.priceTier && (() => {
                                  const pt = String(r.priceTier).trim();
                                  // Only render if it looks like a tier symbol ($$$ etc) or a non-numeric label
                                  const isTierSymbol = /^\$+$/.test(pt) && pt.length >= 2;
                                  const isLabel = /budget|mid|upscale|fine|cheap|affordable|luxury/i.test(pt);
                                  if (isTierSymbol || isLabel) return <span style={{ fontSize: 12, color: t.gold, fontWeight: 600 }}>· {pt}</span>;
                                  return null;
                                })()}
                                {r.area && <span style={{ fontSize: 12, color: t.muted }}>· {r.area}</span>}
                              </div>
                            </div>
                            <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 6, flexShrink: 0 }}>
                              {r.rating != null && (
                                <div style={{ padding: '3px 10px', borderRadius: 20, background: t.goldSoft, color: t.gold, fontSize: 12, fontWeight: 700 }}>★ {Number(r.rating).toFixed(1)}</div>
                              )}
                              {r.bookingUrl && (
                                <a href={r.bookingUrl} target="_blank" rel="noopener noreferrer" onClick={e => e.stopPropagation()} style={{ fontSize: 11.5, color: '#fff', textDecoration: 'none', fontWeight: 700, padding: '5px 12px', borderRadius: 999, background: t.accent, whiteSpace: 'nowrap' }}>Reserve</a>
                              )}
                            </div>
                          </div>
                        ))}

                        {/* Live breweries & bars (Open Brewery DB) */}
                        {plan.breweries && plan.breweries.length > 0 && (
                          <>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 8, marginBottom: 2 }}>
                              <span style={{ fontSize: 13, fontWeight: 700, color: t.text }}>🍺 Breweries & bars</span>
                              <span style={{ padding: '2px 7px', borderRadius: 20, fontSize: 9.5, fontWeight: 700, background: dark ? 'rgba(99,102,241,0.14)' : 'rgba(99,102,241,0.09)', color: '#818cf8', border: '1px solid rgba(99,102,241,0.28)' }}>LIVE</span>
                            </div>
                            {plan.breweries.map((b, i) => (
                              <div key={`brew-${i}`} style={{
                                padding: '12px 16px', borderRadius: 14, border: `1px solid ${t.border}`, background: t.surface,
                                display: 'flex', alignItems: 'center', gap: 14, transition: 'border-color 0.12s',
                              }}
                              onMouseEnter={e => { e.currentTarget.style.borderColor = t.accent; }}
                              onMouseLeave={e => { e.currentTarget.style.borderColor = t.border; }}
                              >
                                <div style={{ width: 40, height: 40, borderRadius: 10, background: dark ? 'rgba(180,140,40,0.18)' : 'rgba(180,140,40,0.10)', color: t.gold, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0, fontSize: 18 }}>🍺</div>
                                <div style={{ flex: 1, minWidth: 0 }}>
                                  <div style={{ fontSize: 14, fontWeight: 700, color: t.text, marginBottom: 2 }}>{b.name}</div>
                                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                                    {b.type && <span style={{ fontSize: 10.5, fontWeight: 700, textTransform: 'capitalize', color: t.gold, background: t.goldSoft, borderRadius: 20, padding: '2px 8px' }}>{b.type}</span>}
                                    {b.area && <span style={{ fontSize: 12, color: t.muted }}>{b.area}</span>}
                                  </div>
                                </div>
                                <a href={`https://www.google.com/maps/search/${encodeURIComponent(`${b.name} ${b.area || plan.dest || ''}`)}`} target="_blank" rel="noopener noreferrer" style={{ fontSize: 11.5, color: '#fff', textDecoration: 'none', fontWeight: 700, padding: '5px 12px', borderRadius: 999, background: t.accent, whiteSpace: 'nowrap', flexShrink: 0 }}>Map →</a>
                              </div>
                            ))}
                          </>
                        )}
                      </div>
                    )}

                    {/* EVENTS — live, currently-running events (Ticketmaster) */}
                    {panel === 'events' && (
                      <div className="fade-up" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                        {!plan.events || !plan.events.length ? (
                          <div style={{ color: t.muted, fontSize: 13, textAlign: 'center', padding: 20 }}>No live events found for these dates.</div>
                        ) : plan.events.map((ev, i) => (
                          <div key={`ev-${i}`} style={{
                            padding: '14px 16px', borderRadius: 14, border: `1px solid ${t.border}`, background: t.surface,
                            display: 'flex', alignItems: 'flex-start', gap: 14, transition: 'border-color 0.12s',
                          }}
                          onMouseEnter={e => { e.currentTarget.style.borderColor = t.accent; }}
                          onMouseLeave={e => { e.currentTarget.style.borderColor = t.border; }}
                          >
                            <div style={{ width: 42, height: 42, borderRadius: 10, background: dark ? 'rgba(99,102,241,0.16)' : 'rgba(99,102,241,0.09)', color: '#818cf8', display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
                              <Icons.Sparkle size={18} />
                            </div>
                            <div style={{ flex: 1, minWidth: 0 }}>
                              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 4 }}>
                                <span style={{ fontSize: 14, fontWeight: 700, color: t.text }}>{ev.name}</span>
                                <span style={{ padding: '2px 7px', borderRadius: 20, fontSize: 9.5, fontWeight: 700, background: dark ? 'rgba(99,102,241,0.14)' : 'rgba(99,102,241,0.09)', color: '#818cf8', border: '1px solid rgba(99,102,241,0.28)' }}>LIVE</span>
                              </div>
                              <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center', fontSize: 12, color: t.muted }}>
                                {ev.venue && <span style={{ display: 'flex', alignItems: 'center', gap: 4 }}><Icons.Pin size={12} />{ev.venue}</span>}
                                {ev.date && <span style={{ display: 'flex', alignItems: 'center', gap: 4 }}><Icons.Calendar size={12} />{ev.date}</span>}
                              </div>
                            </div>
                            <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 8, flexShrink: 0 }}>
                              {ev.price && <span style={{ fontSize: 12, fontWeight: 700, color: t.green, whiteSpace: 'nowrap' }}>from {ev.price}</span>}
                              <a href={`https://www.google.com/search?q=${encodeURIComponent(`${ev.name} ${ev.venue || plan.dest || ''} tickets`)}`} target="_blank" rel="noopener noreferrer" style={{ fontSize: 11.5, color: '#fff', textDecoration: 'none', fontWeight: 700, padding: '5px 12px', borderRadius: 999, background: t.accent, whiteSpace: 'nowrap' }}>Tickets →</a>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}

                    {/* TIPS */}
                    {panel === 'tips' && (
                      <div className="fade-up" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                        {/* Currency rate */}
                        {plan.currencyRate && (
                          <div style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '14px 16px', borderRadius: 12, border: `1px solid ${t.border}`, background: t.surface }}>
                            <div style={{ width: 32, height: 32, borderRadius: 9, background: t.goldSoft, color: t.gold, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
                              <Icons.Wallet size={14} />
                            </div>
                            <div>
                              <div style={{ fontSize: 11, fontWeight: 700, letterSpacing: '0.07em', color: t.muted, textTransform: 'uppercase', marginBottom: 2 }}>Currency</div>
                              <div style={{ fontSize: 14, fontWeight: 600, color: t.text }}>{plan.currencyRate}</div>
                            </div>
                          </div>
                        )}
                        {/* Web highlights */}
                        {plan.webHighlights.length > 0 && (
                          <div>
                            <div style={{ fontSize: 11, fontWeight: 700, letterSpacing: '0.08em', color: t.muted, textTransform: 'uppercase', marginBottom: 10 }}>From the web</div>
                            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                              {plan.webHighlights.map((item, i) => (
                                <div key={i} style={{ padding: '14px 16px', borderRadius: 12, border: `1px solid ${t.border}`, background: t.surface }}>
                                  <div style={{ fontSize: 13.5, fontWeight: 600, color: t.text, marginBottom: 4, lineHeight: 1.35 }}>
                                    {item.title || item.snippet || String(item)}
                                  </div>
                                  {item.snippet && item.title && (
                                    <div style={{ fontSize: 12.5, color: t.muted, lineHeight: 1.45, marginBottom: item.url ? 8 : 0 }}>
                                      {item.snippet}
                                    </div>
                                  )}
                                  {item.url && (
                                    <a href={item.url} target="_blank" rel="noopener noreferrer" style={{ fontSize: 12, color: t.accent, textDecoration: 'none', fontWeight: 600 }}>
                                      Read more ↗
                                    </a>
                                  )}
                                </div>
                              ))}
                            </div>
                          </div>
                        )}
                        {!plan.currencyRate && !plan.webHighlights.length && (
                          <div style={{ color: t.muted, fontSize: 13, textAlign: 'center', padding: 20 }}>No web research tips available for this trip.</div>
                        )}
                      </div>
                    )}

                  </div>
                </div>
              </div>
            );
          })()}

          {/* ── Date-change popover ── */}
          {datePopover && (
            <div
              style={{ position: 'fixed', inset: 0, zIndex: 200 }}
              onClick={() => setDatePopover(false)}
            >
              <div
                style={{
                  position: 'fixed', top: 116, right: 24, zIndex: 201,
                  background: dark ? 'rgba(18,24,36,0.97)' : '#fff',
                  border: `1px solid ${t.borderHi}`, borderRadius: 18,
                  boxShadow: `0 20px 60px ${dark ? 'rgba(0,0,0,0.6)' : 'rgba(0,0,0,0.14)'}`,
                  padding: '18px 20px', minWidth: 290, maxWidth: 334,
                }}
                onClick={e => e.stopPropagation()}
              >
                {/* Popover header */}
                <div style={{ marginBottom: 12 }}>
                  <div style={{ fontSize: 14, fontWeight: 700, color: t.text, marginBottom: 3 }}>Change trip dates</div>
                  <div style={{ fontSize: 11.5, color: t.muted, lineHeight: 1.5 }}>
                    Marco will replan flights, stay &amp; the day-by-day to match.
                  </div>
                </div>
                <DateRangeCalendar
                  draftStart={draftStart} draftEnd={draftEnd}
                  calY={calY} calM={calM}
                  onPickDay={handleCalPickDay}
                  onPrevMonth={handleCalPrevMonth}
                  onNextMonth={handleCalNextMonth}
                  t={t} dark={dark}
                />
                {/* Footer */}
                <div style={{ marginTop: 12 }}>
                  {draftStart && draftEnd && !(draftStart === startMs && draftEnd === endMs) ? (
                    <button
                      className="btn btn-primary"
                      style={{ width: '100%', padding: '10px 0', borderRadius: 10, fontSize: 13, fontWeight: 700 }}
                      onClick={() => {
                        const dateStr = fmtDateRange(draftStart, draftEnd);
                        setStartMs(draftStart);
                        setEndMs(draftEnd);
                        setDatePopover(false);
                        const newObData = { ...(lastObData || {}), dates: dateStr, startMs: draftStart, endMs: draftEnd };
                        setMessages(prev => [...prev, {
                          role: 'assistant',
                          content: `Updating your itinerary for ${fmtDate(draftStart)} – ${fmtDate(draftEnd)}…`,
                        }]);
                        submitTripQuery(newObData);
                      }}
                    >
                      Update plan
                    </button>
                  ) : (
                    <button
                      className="btn btn-outline"
                      style={{ width: '100%', padding: '10px 0', borderRadius: 10, fontSize: 13 }}
                      onClick={() => setDatePopover(false)}
                    >
                      Done
                    </button>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* ── Map Expanded Modal (global, fixed) ── */}
          {mapExpanded && (() => {
            const coords = agentState?.web_enrichment?.coordinates || agentState?.final_plan?.web_enrichment?.coordinates;
            const dest = agentState?.trip_context?.destination_city || agentState?.trip_context?.destination_country || '';
            const hotels = agentState?.final_plan?.hotels || [];
            const acts = agentState?.final_plan?.activities || [];
            const googleUrl = coords
              ? `https://www.google.com/maps/search/${encodeURIComponent(dest)}/@${coords.lat},${coords.lng},14z`
              : `https://www.google.com/maps/search/${encodeURIComponent(dest)}`;
            return (
              <div
                className="fade-up"
                style={{ position: 'fixed', inset: 0, zIndex: 300, background: 'rgba(0,0,0,0.72)', backdropFilter: 'blur(14px)', display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 40 }}
                onClick={() => setMapExpanded(false)}
              >
                <div
                  style={{ width: '100%', maxWidth: 920, height: '82vh', background: t.surfaceHi, border: `1px solid ${t.borderHi}`, borderRadius: 22, overflow: 'hidden', display: 'flex', flexDirection: 'column', boxShadow: '0 40px 100px rgba(0,0,0,0.55)' }}
                  onClick={e => e.stopPropagation()}
                >
                  <div style={{ height: 54, display: 'flex', alignItems: 'center', padding: '0 14px 0 20px', borderBottom: `1px solid ${t.border}`, gap: 10, flexShrink: 0 }}>
                    <span style={{ width: 26, height: 26, borderRadius: 8, background: t.accentGlow, color: t.accent, display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}><Icons.Pin size={14} /></span>
                    <span style={{ fontSize: 15, fontWeight: 700, color: t.text, flex: 1, letterSpacing: '-0.01em' }}>{dest}</span>
                    <a href={googleUrl} target="_blank" rel="noopener noreferrer" style={{ fontSize: 12, color: t.accent, textDecoration: 'none', fontWeight: 600, padding: '5px 12px', borderRadius: 20, background: t.accentGlow }}>
                      Open in Google Maps ↗
                    </a>
                    <button
                      onClick={() => setMapExpanded(false)}
                      style={{ padding: 8, borderRadius: 10, background: dark ? 'rgba(255,255,255,0.07)' : 'rgba(0,0,0,0.06)', border: 'none', cursor: 'pointer', color: t.muted, display: 'flex', alignItems: 'center', justifyContent: 'center' }}
                    >
                      <Icons.X size={16} />
                    </button>
                  </div>
                  <div style={{ flex: 1, overflow: 'hidden', minHeight: 0 }}>
                    <TravelMap
                      coords={coords}
                      hotels={hotels}
                      activities={acts}
                      destinationCity={dest}
                      isDark={dark}
                    />
                  </div>
                </div>
              </div>
            );
          })()}

          {/* ── Card Detail Modal ── */}
          {activeCard && (
            <div className="fade-up" style={{
              position: 'absolute', top: 0, left: 0, right: 0, bottom: 0,
              background: dark ? 'rgba(10, 15, 24, 0.88)' : 'rgba(250, 248, 245, 0.88)',
              backdropFilter: 'blur(14px)', zIndex: 110,
              display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 40
            }}>
              <div style={{
                background: t.surfaceHi, border: `1px solid ${t.borderHi}`, borderRadius: 24,
                padding: '32px 32px 40px', maxWidth: 650, width: '100%', maxHeight: '85vh', overflowY: 'auto',
                boxShadow: `0 24px 60px ${dark ? 'rgba(0,0,0,0.6)' : 'rgba(0,0,0,0.1)'}`, position: 'relative'
              }}>
                <button onClick={() => setActiveCard(null)} style={{ position: 'absolute', top: 24, right: 24, background: dark ? 'rgba(255,255,255,0.05)' : 'rgba(0,0,0,0.05)', border: 'none', color: t.muted, cursor: 'pointer', padding: 8, borderRadius: '50%', display: 'flex', alignItems: 'center', justifyContent: 'center', transition: 'all 0.2s' }} onMouseEnter={e => e.currentTarget.style.background = dark ? 'rgba(255,255,255,0.1)' : 'rgba(0,0,0,0.1)'} onMouseLeave={e => e.currentTarget.style.background = dark ? 'rgba(255,255,255,0.05)' : 'rgba(0,0,0,0.05)'}>
                  <Icons.X size={18} />
                </button>

                <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 24 }}>
                  <div style={{
                    background: (activeCard === 'fetch_flights' || activeFlightTrip) ? t.accentGlow : (activeCard === 'fetch_hotels' || activeHotel) ? `${t.amber}22` : `${t.green}22`,
                    color: (activeCard === 'fetch_flights' || activeFlightTrip) ? t.accent : (activeCard === 'fetch_hotels' || activeHotel) ? t.amber : t.green,
                    padding: 10, borderRadius: 12
                  }}>
                     {(activeCard === 'fetch_flights' || activeFlightTrip) ? <Icons.Flight size={24} /> : (activeCard === 'fetch_hotels' || activeHotel) ? <Icons.Bed size={24} /> : <Icons.Sun size={24} />}
                  </div>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <h2 style={{ fontSize: 24, fontWeight: 700, color: t.text, margin: 0 }}>
                      {activeFlightTrip
                        ? `Flight ${activeFlightIndex + 1} Details`
                        : activeHotel
                          ? `${activeHotel.name || `Hotel ${activeHotelIndex + 1}`} Details`
                          : `${({ fetch_flights: 'Flights', fetch_hotels: 'Accommodations', fetch_weather: 'Environment & Weather' }[activeCard] || activeCard)} Details`}
                    </h2>
                    {activeHotel && (
                      <a
                        href={buildHotelBookingUrl(activeHotel, agentState?.trip_context?.destination_city || agentState?.trip_context?.destination_country || '', agentState?.trip_context || {})}
                        target="_blank"
                        rel="noopener noreferrer"
                        style={{ display: 'inline-flex', alignItems: 'center', marginTop: 8, fontSize: 12, color: '#fff', textDecoration: 'none', fontWeight: 800, padding: '7px 12px', borderRadius: 999, background: t.amber }}
                      >
                        Open booking site
                      </a>
                    )}
                  </div>
                </div>
                <div style={{ color: t.text, fontSize: 14, lineHeight: 1.7 }}>
                  {(() => {
                    const isCacheHit = agentState?.cache_status && agentState.cache_status.toLowerCase() === 'hit';
                    const cacheAnswer = agentState?.cache_answer;
                    let rawData = activeFlightTrip
                      ? activeFlightTrip
                      : activeHotel
                        ? {
                            ...activeHotel,
                            booking_url: buildHotelBookingUrl(activeHotel, agentState?.trip_context?.destination_city || agentState?.trip_context?.destination_country || '', agentState?.trip_context || {}),
                          }
                      : agentState?.planner_task_results?.[activeCard]
                      || agentState?.final_plan?.[activeCard]
                      || agentState?.planner_structured_results?.[activeCard]
                      || (activeCard === 'fetch_weather' ? agentState?.trip_context : null);

                    const extractCacheSection = (text, card) => {
                      const labels = {
                        fetch_flights: ['flights', 'flight', 'airfare', 'טיסות', 'טיסה', 'aviation', 'airline', 'depart', 'return'],
                        fetch_hotels: ['hotels', 'hotel', 'accommodations', 'stay', 'lodging', 'מלונות', 'מלון', 'לינה'],
                        fetch_weather: ['weather', 'climate', 'forecast', 'environment', 'context', 'סביבה', 'מזג אוויר', 'activities', 'experience', 'restaurants', 'transport', 'events', 'attractions', 'itinerary', 'plan', 'budget']
                      };

                      const target = labels[card] || [];
                      const lines = String(text).split(/\r?\n/);
                      let capturing = false;
                      let buffer = [];
                      let captureMode = null;
                      let captureLevel = 0;

                      for (let i = 0; i < lines.length; i++) {
                        const line = lines[i];

                        const headingMatch = line.match(/^(#{1,6})\s+(.*)$/);
                        if (headingMatch) {
                          const level = headingMatch[1].length;
                          const title = headingMatch[2].toLowerCase();

                          if (target.some(lbl => title.includes(lbl))) {
                            capturing = true;
                            captureMode = 'header';
                            captureLevel = level;
                            buffer = [];
                            continue;
                          } else if (capturing && captureMode === 'header' && level <= captureLevel) {
                            break;
                          } else if (capturing && captureMode === 'bold') {
                            break;
                          }
                        }

                        const boldMatch = line.match(/^\s*[-*]?\s*\*\*([^*]+)\*\*\s*:?/);
                        if (boldMatch && !headingMatch) {
                          const boldText = boldMatch[1].toLowerCase();

                          if (!capturing && target.some(lbl => boldText.includes(lbl))) {
                            capturing = true;
                            captureMode = 'bold';
                            buffer = [];
                          } else if (capturing && captureMode === 'bold') {
                            if (!target.some(lbl => boldText.includes(lbl))) {
                              break;
                            }
                          }
                        }

                        if (capturing) {
                          buffer.push(line);
                        }
                      }

                      if (buffer.length === 0) {
                        for (let i = 0; i < lines.length; i++) {
                          const normalized = lines[i].toLowerCase();
                          if (target.some(lbl => normalized.includes(lbl))) {
                            for (let j = i; j < lines.length; j++) {
                              if (lines[j].trim() === '' && lines[j+1] && lines[j+1].trim() === '') break;
                              buffer.push(lines[j]);
                            }
                            break;
                          }
                        }
                      }

                      if (buffer.length > 0) return buffer.join('\n').trim();
                      return null;
                    };

                    if (!rawData && isCacheHit && typeof cacheAnswer === 'string') {
                      rawData = extractCacheSection(cacheAnswer, activeCard);
                    }

                    if (!rawData) return <div style={{ padding: 20, textAlign: 'center', color: t.muted, background: t.surface, borderRadius: 16, border: `1px dashed ${t.border}` }}>No detailed information available yet.</div>;

                    // --- 🌟 מנוע העיצוב החדש והסקסי למאמרים (Cache Hits) 🌟 ---
                    const renderCacheString = (text) => {
                      const lines = text.split('\n');
                      const elements = [];
                      let listBuffer = [];

                      const flushList = () => {
                        if (listBuffer.length > 0) {
                          elements.push(
                            <div className="sexy-list" key={`list-${elements.length}`} style={{ marginBottom: '16px' }}>
                              {listBuffer.map((item, idx) => {
                                const parts = item.split(/(\*\*.*?\*\*|\$\d+(?:\.\d{2})?(?:\/night)?)/g);
                                return (
                                  <div key={idx} className="sexy-list-item">
                                    <span className="sexy-list-item-title">
                                      {parts.map((part, pIdx) => {
                                        if (part.startsWith('$')) return <span key={pIdx} style={{color: t.green, fontWeight: 800}}>{part}</span>;
                                        if (part.startsWith('**') && part.endsWith('**')) return <strong key={pIdx} style={{color: t.text, fontWeight: 700}}>{part.slice(2, -2)}</strong>;
                                        return part;
                                      })}
                                    </span>
                                  </div>
                                );
                              })}
                            </div>
                          );
                          listBuffer = [];
                        }
                      };

                      lines.forEach((line, index) => {
                        const trimmed = line.trim();
                        if (!trimmed) {
                          flushList();
                          return;
                        }

                        // זיהוי רשימות
                        if (trimmed.match(/^[-*]\s+/) || trimmed.match(/^\d+\.\s+/)) {
                          listBuffer.push(trimmed.replace(/^[-*]\s+/, '').replace(/^\d+\.\s+/, ''));
                        } else {
                          flushList();
                          if (trimmed.startsWith('### ')) {
                            elements.push(<h3 key={index} style={{ fontSize: 16, fontWeight: 600, margin: '16px 0 8px', color: t.text }}>{trimmed.replace(/^###\s+/, '').replace(/\*\*/g, '')}</h3>);
                          } else if (trimmed.startsWith('## ')) {
                            elements.push(<h2 key={index} style={{ fontSize: 18, fontWeight: 700, margin: '20px 0 10px', color: t.accent }}>{trimmed.replace(/^##\s+/, '').replace(/\*\*/g, '')}</h2>);
                          } else if (trimmed.startsWith('# ')) {
                            elements.push(<h1 key={index} style={{ fontSize: 22, fontWeight: 800, margin: '24px 0 12px', color: t.text }}>{trimmed.replace(/^#\s+/, '').replace(/\*\*/g, '')}</h1>);
                          } else {
                            if (trimmed.match(/^\*\*.*?\*\*\s*$/) || trimmed.match(/^\*\*.*?\*\*:/)) {
                                elements.push(<div key={index} style={{ fontSize: 15, fontWeight: 700, margin: '16px 0 6px', color: t.accent }}>{trimmed.replace(/\*\*/g, '')}</div>);
                            } else {
                                elements.push(<div key={index} style={{ fontSize: 14.5, color: t.text, lineHeight: 1.6, marginBottom: '8px' }}>
                                  {trimmed.split(/(\*\*.*?\*\*|\$\d+(?:\.\d{2})?(?:\/night)?)/g).map((part, pIdx) => {
                                    if (part.startsWith('$')) return <span key={pIdx} style={{color: t.green, fontWeight: 800}}>{part}</span>;
                                    if (part.startsWith('**') && part.endsWith('**')) return <strong key={pIdx} style={{color: t.text}}>{part.slice(2, -2)}</strong>;
                                    return part;
                                  })}
                                </div>);
                            }
                          }
                        }
                      });
                      flushList();
                      return <>{elements}</>;
                    };
                    // --------------------------------------------------------

                    let data = rawData;

                    // כאן אנחנו משתמשים במנוע החדש שלנו לטקסט!
                    if (typeof rawData === 'string') {
                      try {
                        data = JSON.parse(rawData);
                      } catch {
                        // אם זה טקסט רגיל (ולא JSON נקי) -> הפעל את העיצוב המודרני:
                        return <div className="cache-modal-md">{renderCacheString(rawData)}</div>;
                      }
                    }

                    // פונקציה שהופכת רשימות של טקסט ל"כרטיסיות" מתוך JSON נקי (Miss)
                    const renderValue = (k, v) => {
                      if (v === null || v === undefined || String(v).trim() === '') {
                        return <span style={{ color: t.muted, opacity: 0.5 }}>—</span>;
                      }
                      if (k.toLowerCase() === 'price' && typeof v === 'number') {
                        return <span style={{ color: t.green, fontWeight: 700 }}>${v}</span>;
                      }
                      if (typeof v === 'object') return JSON.stringify(v);

                      const strVal = String(v).trim();
                      const key = k.toLowerCase();

                      if (looksLikeUrl(strVal) || ((key.includes('url') || key.includes('link') || key.includes('website') || key.includes('booking')) && looksLikeUrl(strVal))) {
                        return (
                          <a
                            href={strVal}
                            target="_blank"
                            rel="noopener noreferrer"
                            style={{ display: 'inline-flex', alignItems: 'center', width: 'fit-content', maxWidth: '100%', color: '#fff', textDecoration: 'none', fontWeight: 800, padding: '8px 12px', borderRadius: 999, background: key.includes('flight') ? t.accent : t.amber, whiteSpace: 'nowrap' }}
                          >
                            Open booking site
                          </a>
                        );
                      }

                      // בדיקה אם הטקסט מכיל רשימה (נקודות, מקפים וכו')
                      if (strVal.includes('\n- ') || strVal.includes('\n* ') || strVal.startsWith('- ') || strVal.startsWith('* ')) {
                        const lines = strVal.split('\n').filter(l => l.trim());
                        return (
                          <div className="sexy-list">
                            {lines.map((line, idx) => {
                              const cleanLine = line.replace(/^[-*]\s*/, '').trim();
                              if (!cleanLine) return null;

                              const parts = cleanLine.split(/(\$\d+(?:\.\d{2})?(?:\/night)?)/);

                              return (
                                <div key={idx} className="sexy-list-item">
                                  <span className="sexy-list-item-title">
                                    {parts.map((part, pIdx) => part.startsWith('$') ? <span key={pIdx} style={{color: t.green, fontWeight: 800}}>{part}</span> : part)}
                                  </span>
                                </div>
                              );
                            })}
                          </div>
                        );
                      }
                      return <div style={{ whiteSpace: 'pre-wrap', lineHeight: 1.6, marginTop: '4px', fontSize: '14.5px' }}>{strVal}</div>;
                    };

                    if (Array.isArray(data)) {
                      return (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                          {data.map((item, i) => (
                            <div key={i} style={{ padding: '20px', display: 'flex', flexWrap: 'wrap', gap: '20px 32px', background: t.surface, border: `1px solid ${t.border}`, borderRadius: 16 }}>
                              {typeof item === 'object' && item !== null ? (
                                Object.entries(item).map(([k, v]) => (
                                  <div key={k} style={{ display: 'flex', flexDirection: 'column', flex: '1 1 200px' }}>
                                    <span style={{ fontSize: 11, textTransform: 'uppercase', color: t.muted, fontWeight: 700, letterSpacing: '0.05em', marginBottom: 4 }}>
                                      {k.replace(/_/g, ' ')}
                                    </span>
                                    <span style={{ fontSize: 15, fontWeight: 600, color: t.text, whiteSpace: 'pre-wrap', lineHeight: 1.5 }}>
                                      {renderValue(k, v)}
                                    </span>
                                  </div>
                                ))
                              ) : (
                                <span style={{ color: t.text }}>{String(item)}</span>
                              )}
                            </div>
                          ))}
                        </div>
                      );
                    }

                    if (typeof data === 'object' && data !== null) {
                      return (
                        <div style={{ background: t.surface, border: `1px solid ${t.border}`, borderRadius: 16, padding: '20px', display: 'flex', flexWrap: 'wrap', gap: '20px 32px' }}>
                          {Object.entries(data).map(([k, v]) => (
                            <div key={k} style={{ display: 'flex', flexDirection: 'column', flex: '1 1 200px' }}>
                              <span style={{ fontSize: 11, textTransform: 'uppercase', color: t.muted, fontWeight: 700, letterSpacing: '0.05em', marginBottom: 4 }}>
                                {k.replace(/_/g, ' ')}
                              </span>
                              <span style={{ fontSize: 15, fontWeight: 600, color: t.text, whiteSpace: 'pre-wrap', lineHeight: 1.5 }}>
                                {renderValue(k, v)}
                              </span>
                            </div>
                          ))}
                        </div>
                      );
                    }

                    return <div style={{ whiteSpace: 'pre-wrap', fontFamily: 'monospace', fontSize: 14, background: t.surface, padding: 20, borderRadius: 16 }}>{String(data)}</div>;
                  })()}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* ── Mobile Tab Bar ── */}
      {isMobile && hasPlan && (
        <div style={{
          position: 'fixed', bottom: 0, left: 0, right: 0, zIndex: 200,
          background: dark ? 'rgba(14,18,26,0.96)' : 'rgba(250,248,245,0.96)',
          backdropFilter: 'blur(14px)', borderTop: `1px solid ${t.border}`,
          display: 'flex', padding: '10px 14px', gap: 8,
        }}>
          {[
            { key: 'chat', label: 'Chat', icon: <Icons.Send size={18} /> },
            { key: 'trip', label: 'Trip', icon: <Icons.Map size={18} /> },
          ].map(tab => {
            const active = mobileView === tab.key;
            return (
              <button key={tab.key} onClick={() => {
                setMobileView(tab.key);
              }} style={{
                flex: 1, height: 44, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: 3,
                border: 'none', borderRadius: 10, cursor: 'pointer', fontFamily: 'inherit', fontWeight: 600, fontSize: 11,
                background: active ? t.accent : 'transparent',
                color: active ? (dark ? '#111622' : '#fff') : t.muted,
                transition: 'all 0.15s',
              }}>
                {tab.icon}
                {tab.label}
              </button>
            );
          })}
        </div>
      )}

      {/* ── Security Scorecard Side Panel ──────────────────────────────── */}
      {scorecardOpen && scorecard && (
        <ScorecardPanel data={scorecard} onClose={() => setScorecardOpen(false)} dark={dark} />
      )}

      {/* ── Log Overlay ────────────────────────────────────────────────── */}
      {logsOpen && (
        <div style={{
          position: 'fixed', inset: 0, zIndex: 900,
          background: 'rgba(10,15,30,0.92)',
          backdropFilter: 'blur(6px)',
          display: 'flex', flexDirection: 'column',
          padding: '24px 32px',
        }}>
          {/* Header */}
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 16 }}>
            <span style={{ color: '#38bdf8', fontFamily: 'monospace', fontWeight: 700, fontSize: 15, letterSpacing: '0.08em', display: 'flex', alignItems: 'center', gap: 8 }}>
              <Icons.Monitor size={15} /> BACKEND LOGS
            </span>
            <span style={{ color: '#475569', fontFamily: 'monospace', fontSize: 12 }}>{logLines.length} lines</span>
            <div style={{ flex: 1 }} />
            <button
              onClick={() => setLogLines([])}
              style={{ background: 'transparent', border: '1px solid #334155', color: '#64748b', borderRadius: 6, padding: '3px 12px', cursor: 'pointer', fontSize: 12, fontFamily: 'monospace' }}
            >clear</button>
            <button
              onClick={() => setLogsOpen(false)}
              style={{ background: '#334155', border: 'none', color: '#e2e8f0', borderRadius: 6, padding: '3px 14px', cursor: 'pointer', fontSize: 13, fontFamily: 'monospace' }}
            >✕ close</button>
          </div>

          {/* Log lines */}
          <div style={{
            flex: 1, overflowY: 'auto',
            background: '#070c18',
            borderRadius: 12,
            border: '1px solid #1e293b',
            padding: '12px 16px',
            fontFamily: 'monospace', fontSize: 12,
          }}>
            {logLines.length === 0 && (
              <div style={{ color: '#475569', padding: 8 }}>Waiting for backend activity...</div>
            )}
            {logLines.map((line, i) => {
              const lvl = (line.level || '').toUpperCase();
              const color = lvl === 'ERROR' ? '#f87171'
                : lvl === 'WARNING'  ? '#fbbf24'
                : lvl === 'DEBUG'    ? '#6b7280'
                : '#7dd3fc';
              return (
                <div key={i} style={{ display: 'flex', gap: 10, marginBottom: 3, lineHeight: '1.6' }}>
                  <span style={{ color: '#334155', flexShrink: 0, minWidth: 64 }}>{line.time}</span>
                  <span style={{ color, flexShrink: 0, minWidth: 60, fontWeight: 600 }}>{lvl}</span>
                  <span style={{ color: '#818cf8', flexShrink: 0, minWidth: 140 }}>{line.name}</span>
                  <span style={{ color: '#cbd5e1', wordBreak: 'break-all' }}>{line.message}</span>
                </div>
              );
            })}
            <div ref={logsEndRef} />
          </div>
        </div>
      )}

      {/* ── Toast (Epic 3 — optimistic-UI rollback / error feedback) ── */}
      {toast && (
        <div
          role="status"
          aria-live="polite"
          onClick={() => setToast(null)}
          style={{
            position: 'fixed', bottom: 24, left: '50%', transform: 'translateX(-50%)',
            zIndex: 4000, maxWidth: 420, padding: '12px 18px', borderRadius: 12, cursor: 'pointer',
            fontSize: 13.5, fontWeight: 600, color: '#fff', fontFamily: "'Geist', system-ui, sans-serif",
            background: toast.kind === 'error' ? 'rgba(185, 28, 28, 0.96)' : 'rgba(2, 132, 199, 0.96)',
            boxShadow: '0 8px 28px rgba(0,0,0,0.35)', backdropFilter: 'blur(8px)',
            display: 'flex', alignItems: 'center', gap: 10,
          }}
        >
          <span style={{ display: 'flex', alignItems: 'center' }}>
            {toast.kind === 'error' ? <Icons.X size={15} /> : <Icons.Check size={15} />}
          </span>
          <span>{toast.msg}</span>
        </div>
      )}
    </>
    </GoogleOAuthProvider>
  );
}
