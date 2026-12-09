import UN_MEMBER_COUNTRY_CODES from './un-member-country-codes.json' with { type: 'json' };

const SESSION_LIFETIME = 30 * 24 * 60 * 60 * 1000;
const PASSWORD_ITERATIONS = 120000;
const EVENT_DISCIPLINES = new Set(['track', 'relay', 'ekiden', 'jump', 'throw', 'road', 'practice']);
const FIELD_EVENT_KINDS = new Set(['long_jump', 'triple_jump', 'high_jump', 'pole_vault', 'shot_put', 'discus', 'hammer', 'javelin']);
const SUBADMIN_PERMISSIONS = ['support', 'announcements', 'venues', 'organizers', 'races', 'audit', 'teams'];
const DEFAULT_MAINTENANCE_MESSAGE = 'メンテナンス中です。復旧までしばらくお待ちください。';
const encoder = new TextEncoder();
const countryDisplayNames = new Intl.DisplayNames(['ja'], { type: 'region' });
let adminReady = false;
let adminInitialization;

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function reply(status, body, headers = {}) {
  return { status, body, headers, changed: false };
}

function jsonResponse(result) {
  const headers = new Headers(result.headers);
  headers.set('content-type', 'application/json; charset=utf-8');
  headers.set('cache-control', 'no-store');
  return new Response(JSON.stringify(result.body), { status: result.status, headers });
}

async function loadState(env) {
  return env.DB.load();
}

function maintenanceStatus(state) {
  const settings = state.maintenance || {};
  return {
    enabled: settings.enabled === true,
    message: typeof settings.message === 'string' && settings.message.trim()
      ? settings.message.trim()
      : DEFAULT_MAINTENANCE_MESSAGE,
  };
}

function venueCountryCode(venue) {
  if (UN_MEMBER_COUNTRY_CODES.includes(venue.countryCode)) return venue.countryCode;
  return venue.type === 'domestic' ? 'JP' : '';
}

function venueCodeFor(venue) {
  const id = String(venue.id || '').replaceAll('-', '');
  if (!/^[0-9a-f]{32}$/i.test(id)) throw new Error('Invalid venue ID');
  return BigInt(`0x${id}`).toString(10);
}

function venueDetails(venue) {
  const countryCode = venueCountryCode(venue);
  return {
    ...venue,
    countryCode,
    country: countryCode ? countryDisplayNames.of(countryCode) : '',
    sokuhoCode: venueCodeFor(venue),
  };
}

function normalizeVenuePart(value) {
  return String(value || '').trim().normalize('NFKC').toLocaleLowerCase();
}

function matchesVenue(left, right) {
  return venueCountryCode(left) === right.countryCode
    && normalizeVenuePart(left.name) === normalizeVenuePart(right.name)
    && normalizeVenuePart(left.location) === normalizeVenuePart(right.location);
}

async function transact(env, operation) {
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const snapshot = await loadState(env);
    const result = operation(snapshot.state);
    if (!result.changed) return result;
    if (await env.DB.compareAndSwap(snapshot.version, snapshot.state)) return result;
  }
  throw new HttpError(503, '現在アクセスが集中しています。しばらくしてから再試行してください');
}

function hex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function fromHex(value) {
  return Uint8Array.from(value.match(/.{2}/g) || [], (part) => Number.parseInt(part, 16));
}

async function digest(value) {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(value))));
}

async function hashPassword(password, salt, iterations = PASSWORD_ITERATIONS) {
  const key = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({
    name: 'PBKDF2',
    hash: 'SHA-256',
    salt: fromHex(salt),
    iterations,
  }, key, 256);
  return hex(new Uint8Array(bits));
}

function secureEqual(left, right) {
  if (left.length !== right.length) return false;
  let mismatch = 0;
  for (let index = 0; index < left.length; index += 1) mismatch |= left.charCodeAt(index) ^ right.charCodeAt(index);
  return mismatch === 0;
}

function randomHex(length) {
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  return hex(bytes);
}

function randomRaceId() {
  const bytes = crypto.getRandomValues(new Uint8Array(9));
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

function cookieMap(request) {
  const cookies = Object.fromEntries((request.headers.get('cookie') || '').split(';').map((part) => {
    const separator = part.indexOf('=');
    return separator < 0 ? ['', ''] : [part.slice(0, separator).trim(), part.slice(separator + 1).trim()];
  }).filter(([name]) => name));
  const sessionHeader = request.headers.get('x-sokuho-session');
  if (sessionHeader) cookies.sokuho_session = sessionHeader;
  return cookies;
}

function sessionCookie(request, token, maxAge = SESSION_LIFETIME / 1000) {
  const secure = new URL(request.url).protocol === 'https:' ? '; Secure' : '';
  return `sokuho_session=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`;
}

function currentUser(state, tokenHash) {
  if (!tokenHash) return null;
  const session = state.accounts.sessions[tokenHash];
  if (!session || session.expiresAt <= Date.now()) return null;
  const user = state.accounts.users.find((item) => item.id === session.userId);
  return user ? {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    mustChangePassword: Boolean(user.mustChangePassword),
    isSubadmin: Boolean(user.isSubadmin),
    affiliation: user.affiliation || '',
    permissions: user.isSubadmin ? [...new Set([...(user.permissions || []), 'teams'])] : [],
  } : null;
}

function ownsRace(user, race) {
  return user?.role === 'organizer' && race.ownerId === user.id;
}

function isFullAdmin(user) {
  return user?.role === 'admin' && !user.isSubadmin;
}

function collaboratesOnRace(user, race) {
  return user?.role === 'organizer' && (race.collaborationGroup?.memberIds || []).includes(user.id);
}

function canManageRace(user, race) {
  return isFullAdmin(user) || ownsRace(user, race) || collaboratesOnRace(user, race);
}

function canManageGroup(user, race) {
  return isFullAdmin(user) || ownsRace(user, race);
}

function accountLabel(accounts, userId) {
  const user = accounts.users.find((item) => item.id === userId);
  return user ? { id: user.id, name: user.name, email: user.email } : null;
}

function groupDetails(race, accounts) {
  if (!race.collaborationGroup) return null;
  return {
    createdAt: race.collaborationGroup.createdAt,
    owner: accountLabel(accounts, race.ownerId),
    members: race.collaborationGroup.memberIds.map((id) => accountLabel(accounts, id)).filter(Boolean),
  };
}

function publicRace(race) {
  const { ownerId, collaborationGroup, ...publicData } = race;
  return { ...publicData, type: race.type || 'local' };
}

function organizerRaceDetails(race, user, accounts) {
  return {
    ...publicRace(race),
    owner: accountLabel(accounts, race.ownerId),
    relation: isFullAdmin(user) ? 'admin' : ownsRace(user, race) ? 'owner' : 'collaborator',
    groupMemberCount: race.collaborationGroup?.memberIds.length || 0,
  };
}

function addAuditEntry(state, user, race, action, before, after) {
  state.auditLog ||= [];
  state.auditLog.push({
    id: crypto.randomUUID(),
    actorId: user.id,
    actorRole: user.role,
    raceId: race.id,
    raceTitle: race.title,
    action,
    before: structuredClone(before),
    after: structuredClone(after),
    createdAt: Date.now(),
  });
}

async function ensureAdmin(env) {
  const email = String(env.ADMIN_EMAIL || '').trim().toLowerCase();
  const password = env.ADMIN_PASSWORD || '';
  if (!email || !password) return;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 12) {
    throw new Error('ADMIN_EMAILと12文字以上のADMIN_PASSWORDを設定してください');
  }
  if (adminReady) return;
  if (!adminInitialization) {
    adminInitialization = initializeAdmin(env, email, password)
      .then(() => { adminReady = true; })
      .catch((error) => {
        adminInitialization = null;
        throw error;
      });
  }
  await adminInitialization;
}

async function initializeAdmin(env, email, password) {
  const { state } = await loadState(env);
  const existingAdmin = state.accounts.users.find((user) => user.email === email && user.role === 'admin');
  if (existingAdmin) {
    const currentHash = await hashPassword(password, existingAdmin.salt, existingAdmin.hashIterations || PASSWORD_ITERATIONS);
    if (secureEqual(currentHash, existingAdmin.passwordHash)) return;

    const salt = randomHex(16);
    const passwordHash = await hashPassword(password, salt);
    await transact(env, (latest) => {
      const latestAdmin = latest.accounts.users.find((user) => user.id === existingAdmin.id && user.role === 'admin');
      if (!latestAdmin || latestAdmin.salt !== existingAdmin.salt || latestAdmin.passwordHash !== existingAdmin.passwordHash) {
        throw new HttpError(409, '管理者アカウントが同時に更新されました。もう一度お試しください');
      }
      latestAdmin.salt = salt;
      latestAdmin.passwordHash = passwordHash;
      latestAdmin.hashIterations = PASSWORD_ITERATIONS;
      for (const [sessionId, session] of Object.entries(latest.accounts.sessions)) {
        if (session.userId === latestAdmin.id) delete latest.accounts.sessions[sessionId];
      }
      const updated = reply(200, {});
      updated.changed = true;
      return updated;
    });
    console.log('Administrator password synchronized');
    return;
  }

  const salt = randomHex(16);
  const passwordHash = await hashPassword(password, salt);
  const result = await transact(env, (latest) => {
    const existingUser = latest.accounts.users.find((user) => user.email === email);
    if (existingUser?.role === 'admin') return reply(200, {});
    if (existingUser) throw new Error('ADMIN_EMAIL is already registered as an organizer; use a separate email');
    latest.accounts.users.push({
      id: crypto.randomUUID(),
      name: '管理者',
      email,
      role: 'admin',
      salt,
      passwordHash,
      hashIterations: PASSWORD_ITERATIONS,
      createdAt: Date.now(),
    });
    const created = reply(201, {});
    created.changed = true;
    return created;
  });
  if (result.status === 201) console.log('Administrator account initialized');
}

async function requestBody(request) {
  const text = await request.text();
  if (text.length > 1_000_000) throw new HttpError(413, 'リクエストが大きすぎます');
  try {
    return JSON.parse(text || '{}');
  } catch {
    throw new HttpError(400, 'JSONの形式が正しくありません');
  }
}

function statusForUser(user) {
  return user ? 403 : 401;
}

function subadminAccessDenied(user, pathname, method) {
  if (!user?.isSubadmin) return false;
  const permissions = new Set(user.permissions || []);
  const allowed = (...required) => required.some((permission) => permissions.has(permission));
  if (pathname === '/api/admin/summary' || pathname === '/api/admin/profile') return false;
  if (pathname === '/api/admin/maintenance' || pathname.startsWith('/api/admin/admins')
    || pathname.startsWith('/api/admin/subadmins')) return true;
  if (pathname.startsWith('/api/admin/organizers/') && pathname.endsWith('/reset-password')) {
    return !allowed('support', 'organizers');
  }
  if (pathname.startsWith('/api/admin/organizers')) return !allowed('organizers');
  if (pathname.startsWith('/api/admin/support')) return !allowed('support');
  if (pathname.startsWith('/api/admin/announcements')) return !allowed('announcements');
  if (pathname.startsWith('/api/admin/venues') || pathname.startsWith('/api/admin/venue-requests')) {
    return !allowed('venues');
  }
  if (pathname.startsWith('/api/admin/teams')) {
    return !allowed('teams') || !['GET', 'DELETE'].includes(method);
  }
  if (pathname.startsWith('/api/admin/races')) return !allowed('races');
  if (pathname === '/api/support' && method === 'POST') return true;
  if (/^\/api\/support\/[0-9a-f-]{36}\/messages$/i.test(pathname) && method === 'POST') {
    return !allowed('support');
  }
  return pathname.startsWith('/api/admin/');
}

function publicTeamDetails(team) {
  const { region, affiliation, affiliationCode, affiliationCodeId } = teamProfileFields(team);
  return {
    id: team.id,
    name: team.name,
    shortName: team.shortName || '',
    region,
    affiliation,
    affiliationCode,
    affiliationCodeId,
    description: team.description,
    members: (team.members || []).filter((member) => member.consentConfirmed).map((member) => ({
      id: member.id,
      name: member.name,
      nameKana: member.nameKana || '',
      memberType: member.memberType,
      gradeCategory: member.gradeCategory,
      events: member.events,
      personalBests: member.personalBests,
      competitionHistory: member.competitionHistory,
      bio: member.bio,
      photoUrl: member.photoConsent ? member.photoUrl : '',
    })),
  };
}

function teamProfileFields(team) {
  let region = team.region || '';
  let affiliation = team.affiliation || '';
  if (!affiliation) {
    const legacyCombined = region.match(/^(.+?(?:都|道|府|県))\s*[・/／]\s*(.+)$/);
    if (legacyCombined) [, region, affiliation] = legacyCombined;
  }
  return {
    region,
    affiliation,
    affiliationCode: team.affiliationCode || '',
    affiliationCodeId: team.affiliationCodeId || '',
  };
}

function recordTeamAudit(state, entry, user) {
  state.teamAuditLog ||= [];
  state.teamAuditLog.unshift({
    id: crypto.randomUUID(),
    ...entry,
    actorId: user.id,
    createdAt: Date.now(),
  });
  state.teamAuditLog = state.teamAuditLog.slice(0, 200);
}

function parseTeamList(value, limit, maxLength) {
  const entries = Array.isArray(value) ? value : String(value || '').split(/[\n,]/);
  return entries
    .map((item) => String(item || '').trim().slice(0, maxLength))
    .filter(Boolean)
    .slice(0, limit);
}

function teamMemberFields(body) {
  const name = typeof body?.name === 'string' ? body.name.trim().slice(0, 80) : '';
  const nameKana = typeof body?.nameKana === 'string' ? body.nameKana.trim().slice(0, 100) : '';
  const memberType = body?.memberType;
  const gradeCategory = typeof body?.gradeCategory === 'string' ? body.gradeCategory.trim().slice(0, 40) : '';
  const events = parseTeamList(body?.events, 20, 60);
  const personalBests = typeof body?.personalBests === 'string' ? body.personalBests.trim().slice(0, 2000) : '';
  const competitionHistory = typeof body?.competitionHistory === 'string' ? body.competitionHistory.trim().slice(0, 3000) : '';
  const bio = typeof body?.bio === 'string' ? body.bio.trim().slice(0, 800) : '';
  if (!name || !['athlete', 'manager'].includes(memberType)
    || (memberType === 'athlete' && (!nameKana || !gradeCategory))
    || body?.consentConfirmed !== true) return null;
  return {
    name,
    nameKana,
    memberType,
    gradeCategory,
    events,
    personalBests,
    competitionHistory,
    bio,
    consentConfirmed: true,
    consentedAt: Date.now(),
    photoConsent: body?.photoConsent === true,
  };
}

function normalizedStages(value) {
  return Array.isArray(value)
    ? value.map((stage) => String(stage || '').trim().slice(0, 80)).filter(Boolean).slice(0, 20)
    : [];
}

function validFieldAttempts(attempts, fieldKind) {
  const vertical = ['high_jump', 'pole_vault'].includes(fieldKind);
  const maximum = vertical ? 40 : 6;
  return Array.isArray(attempts) && attempts.length <= maximum && attempts.every((attempt) => {
    if (!attempt || !['valid', 'foul', 'pass'].includes(attempt.status)) return false;
    if (vertical && (!Number.isFinite(attempt.height) || attempt.height <= 0)) return false;
    if (vertical && attempt.status === 'valid' && attempt.value !== attempt.height) return false;
    return attempt.status !== 'valid' || (typeof attempt.value === 'number' && Number.isFinite(attempt.value) && attempt.value >= 0);
  });
}

function validSplits(splits, stageCount) {
  if (!Array.isArray(splits) || splits.length > stageCount) return false;
  let previous = 0;
  for (const split of splits) {
    if (!Number.isFinite(split) || split <= previous) return false;
    previous = split;
  }
  return true;
}

function decodeTeamPhoto(data) {
  if (typeof data !== 'string') throw new HttpError(400, '写真データを選択してください');
  const match = data.match(/^data:image\/jpeg;base64,([A-Za-z0-9+/]+={0,2})$/);
  if (!match) throw new HttpError(400, '写真はJPEG形式で登録してください');
  const binary = atob(match[1]);
  if (!binary.length || binary.length > 600 * 1024) {
    throw new HttpError(413, '写真の圧縮後サイズは600KB以下にしてください');
  }
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

async function uploadTeamPhoto(env, data) {
  const bytes = decodeTeamPhoto(data);
  if (typeof env.DB.uploadTeamPhoto !== 'function') {
    throw new HttpError(503, '写真ストレージが設定されていません');
  }
  const key = `${crypto.randomUUID()}.jpg`;
  const url = await env.DB.uploadTeamPhoto(key, bytes, 'image/jpeg');
  if (typeof url !== 'string' || !url) throw new HttpError(503, '写真を保存できませんでした');
  return { key, url };
}

async function removeTeamPhotos(env, keys) {
  const uniqueKeys = [...new Set(keys.filter(Boolean))];
  if (!uniqueKeys.length) return null;
  if (typeof env.DB.deleteTeamPhoto !== 'function') {
    return '写真ストレージに接続できず、不要な写真を削除できませんでした。';
  }
  const failures = [];
  for (const key of uniqueKeys) {
    try {
      await env.DB.deleteTeamPhoto(key);
    } catch (error) {
      console.error('チーム写真を削除できませんでした', key, error);
      failures.push(key);
    }
  }
  return failures.length ? `${failures.length}件の写真を削除できませんでした。` : null;
}

async function routeApi(request, env, url, user, tokenHash, initialState) {
  const { pathname } = url;

  if (pathname === '/api/maintenance' && request.method === 'GET') {
    return reply(200, maintenanceStatus(initialState));
  }

  if (pathname === '/api/auth/me' && request.method === 'GET') return reply(200, { user });
  const maintenance = maintenanceStatus(initialState);
  const publicRaceRead = request.method === 'GET'
    && /^\/api\/races\/[A-Za-z0-9_-]{12}(?:\/(?:snapshot|stream))?$/.test(pathname);
  const allowedDuringMaintenance = ['/api/auth/me', '/api/auth/login', '/api/auth/logout', '/api/time'].includes(pathname)
    || publicRaceRead;
  if (maintenance.enabled && (
    (pathname === '/api/auth/register' && request.method === 'POST')
    || (user?.role === 'organizer' && !allowedDuringMaintenance)
  )) {
    return reply(503, { error: maintenance.message, maintenance: true });
  }
  if (user?.mustChangePassword && !['/api/auth/me', '/api/auth/logout', '/api/auth/password/change'].includes(pathname)) {
    return reply(403, { error: '一時パスワードを変更してからご利用ください' });
  }
  if (subadminAccessDenied(user, pathname, request.method)) {
    return reply(403, { error: 'この操作を行う権限がありません' });
  }

  if (pathname === '/api/auth/register' && request.method === 'POST') {
    const body = await requestBody(request);
    const name = String(body.name || '').trim().slice(0, 60);
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 12) {
      return reply(400, { error: '名前、正しいメールアドレス、12文字以上のパスワードを入力してください' });
    }
    const salt = randomHex(16);
    const passwordHash = await hashPassword(password, salt);
    const token = randomHex(32);
    const sessionId = await digest(token);
    const result = await transact(env, (state) => {
      if (state.accounts.users.some((item) => item.email === email)) {
        return reply(409, { error: 'このメールアドレスは登録済みです' });
      }
      const newUser = {
        id: crypto.randomUUID(),
        name,
        email,
        role: 'organizer',
        salt,
        passwordHash,
        hashIterations: PASSWORD_ITERATIONS,
        createdAt: Date.now(),
      };
      state.accounts.users.push(newUser);
      state.accounts.sessions[sessionId] = { userId: newUser.id, expiresAt: Date.now() + SESSION_LIFETIME };
      const created = reply(201, { user: { id: newUser.id, name, email, role: newUser.role } }, {
        'set-cookie': sessionCookie(request, token),
        'x-sokuho-session': token,
      });
      created.changed = true;
      return created;
    });
    return result;
  }

  if (pathname === '/api/auth/login' && request.method === 'POST') {
    const body = await requestBody(request);
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    const expectedRole = body.expectedRole;
    if (expectedRole !== undefined && !['organizer', 'admin'].includes(expectedRole)) {
      return reply(400, { error: 'ログイン画面の種別が正しくありません' });
    }
    const { state } = await loadState(env);
    const foundUser = state.accounts.users.find((item) => item.email === email);
    const salt = foundUser?.salt || '00000000000000000000000000000000';
    const iterations = foundUser?.hashIterations || PASSWORD_ITERATIONS;
    const actualHash = await hashPassword(password, salt, iterations);
    if (!foundUser || !secureEqual(actualHash, foundUser.passwordHash)) {
      return reply(401, { error: 'メールアドレスまたはパスワードが違います' });
    }
    if (expectedRole && foundUser.role !== expectedRole) {
      return reply(403, {
        error: expectedRole === 'admin'
          ? '管理者アカウントではありません。運営者ログインをご利用ください'
          : '運営者アカウントではありません。管理者ログインをご利用ください',
      });
    }
    const token = randomHex(32);
    const sessionId = await digest(token);
    const result = await transact(env, (latest) => {
      const latestUser = latest.accounts.users.find((item) => item.id === foundUser.id);
      if (!latestUser) return reply(401, { error: 'メールアドレスまたはパスワードが違います' });
      latest.accounts.sessions[sessionId] = { userId: latestUser.id, expiresAt: Date.now() + SESSION_LIFETIME };
      const loggedIn = reply(200, {
        user: {
          id: latestUser.id,
          name: latestUser.name,
          email,
          role: latestUser.role,
          mustChangePassword: Boolean(latestUser.mustChangePassword),
          isSubadmin: Boolean(latestUser.isSubadmin),
          affiliation: latestUser.affiliation || '',
          permissions: latestUser.isSubadmin ? latestUser.permissions || [] : [],
        },
      }, { 'set-cookie': sessionCookie(request, token), 'x-sokuho-session': token });
      loggedIn.changed = true;
      return loggedIn;
    });
    return result;
  }

  if (pathname === '/api/auth/logout' && request.method === 'POST') {
    const result = await transact(env, (state) => {
      if (tokenHash) delete state.accounts.sessions[tokenHash];
      const loggedOut = reply(200, { ok: true }, {
        'set-cookie': sessionCookie(request, '', 0),
        'x-sokuho-session': '',
      });
      loggedOut.changed = Boolean(tokenHash);
      return loggedOut;
    });
    return result;
  }

  if (pathname === '/api/auth/password/change' && request.method === 'POST') {
    if (!['organizer', 'admin'].includes(user?.role) || !user.mustChangePassword) {
      return reply(statusForUser(user), { error: '一時パスワードの変更が必要なアカウントのみ利用できます' });
    }
    const body = await requestBody(request);
    const password = String(body.password || '');
    if (password.length < 12) return reply(400, { error: '新しいパスワードは12文字以上にしてください' });
    const salt = randomHex(16);
    const passwordHash = await hashPassword(password, salt);
    return transact(env, (state) => {
      const session = state.accounts.sessions[tokenHash];
      const account = state.accounts.users.find((item) => item.id === user.id && item.role === user.role);
      if (!session || !account || !account.mustChangePassword) {
        return reply(401, { error: 'ログイン状態を確認できません。もう一度ログインしてください' });
      }
      account.salt = salt;
      account.passwordHash = passwordHash;
      account.hashIterations = PASSWORD_ITERATIONS;
      delete account.mustChangePassword;
      for (const [sessionId, item] of Object.entries(state.accounts.sessions)) {
        if (item.userId === account.id && sessionId !== tokenHash) delete state.accounts.sessions[sessionId];
      }
      const changed = reply(200, {
        user: { id: account.id, name: account.name, email: account.email, role: account.role, mustChangePassword: false },
      });
      changed.changed = true;
      return changed;
    });
  }

  if (pathname === '/api/time' && request.method === 'GET') return reply(200, { serverTime: Date.now() });

  if (pathname === '/api/calendar' && request.method === 'GET') {
    if (!['organizer', 'admin'].includes(user?.role)) return reply(statusForUser(user), { error: 'ログインしてください' });
    const { state } = await loadState(env);
    return reply(200, (state.calendarItems || [])
      .filter((item) => isFullAdmin(user) || item.ownerId === user.id)
      .map((item) => ({ ...item, owner: accountLabel(state.accounts, item.ownerId) }))
      .sort((left, right) => left.startsAt - right.startsAt));
  }

  if (pathname === '/api/calendar' && request.method === 'POST') {
    if (!['organizer', 'admin'].includes(user?.role)) return reply(statusForUser(user), { error: 'ログインしてください' });
    const body = await requestBody(request);
    const title = typeof body?.title === 'string' ? body.title.trim().slice(0, 100) : '';
    const label = typeof body?.label === 'string' ? body.label.trim().slice(0, 40) : '';
    const description = typeof body?.description === 'string' ? body.description.trim().slice(0, 500) : '';
    const startsAt = Number(body?.startsAt);
    const endsAt = Number(body?.endsAt);
    const color = typeof body?.color === 'string' && /^#[0-9a-f]{6}$/i.test(body.color) ? body.color : '';
    if (!title || !Number.isFinite(startsAt) || !Number.isFinite(endsAt) || startsAt < 0 || endsAt <= startsAt || !color) {
      return reply(400, { error: '予定名、正しい開始・終了日時、色を入力してください' });
    }
    return transact(env, (state) => {
      state.calendarItems ||= [];
      const item = {
        id: crypto.randomUUID(),
        ownerId: user.id,
        title,
        label,
        description,
        startsAt,
        endsAt,
        color,
        createdAt: Date.now(),
        updatedAt: Date.now(),
      };
      state.calendarItems.push(item);
      const created = reply(201, { item });
      created.changed = true;
      return created;
    });
  }

  const calendarItemMatch = pathname.match(/^\/api\/calendar\/([0-9a-f-]{36})$/i);
  if (calendarItemMatch && ['PATCH', 'DELETE'].includes(request.method)) {
    if (!['organizer', 'admin'].includes(user?.role)) return reply(statusForUser(user), { error: 'ログインしてください' });
    if (request.method === 'DELETE') {
      return transact(env, (state) => {
        const item = (state.calendarItems || []).find((entry) => entry.id === calendarItemMatch[1]);
        if (!item) return reply(404, { error: '予定が見つかりません' });
        if (user.role !== 'admin' && item.ownerId !== user.id) return reply(403, { error: 'この予定を削除する権限がありません' });
        state.calendarItems = state.calendarItems.filter((entry) => entry.id !== item.id);
        const deleted = reply(200, { ok: true });
        deleted.changed = true;
        return deleted;
      });
    }
    const body = await requestBody(request);
    const title = typeof body?.title === 'string' ? body.title.trim().slice(0, 100) : '';
    const label = typeof body?.label === 'string' ? body.label.trim().slice(0, 40) : '';
    const description = typeof body?.description === 'string' ? body.description.trim().slice(0, 500) : '';
    const startsAt = Number(body?.startsAt);
    const endsAt = Number(body?.endsAt);
    const color = typeof body?.color === 'string' && /^#[0-9a-f]{6}$/i.test(body.color) ? body.color : '';
    if (!title || !Number.isFinite(startsAt) || !Number.isFinite(endsAt) || startsAt < 0 || endsAt <= startsAt || !color) {
      return reply(400, { error: '予定名、正しい開始・終了日時、色を入力してください' });
    }
    return transact(env, (state) => {
      const item = (state.calendarItems || []).find((entry) => entry.id === calendarItemMatch[1]);
      if (!item) return reply(404, { error: '予定が見つかりません' });
      if (user.role !== 'admin' && item.ownerId !== user.id) return reply(403, { error: 'この予定を編集する権限がありません' });
      Object.assign(item, { title, label, description, startsAt, endsAt, color, updatedAt: Date.now() });
      const updated = reply(200, { item });
      updated.changed = true;
      return updated;
    });
  }

  if (pathname === '/api/organizer/portal' && request.method === 'GET') {
    if (user?.role !== 'organizer') return reply(statusForUser(user), { error: '運営者としてログインしてください' });
    const { state } = await loadState(env);
    return reply(200, {
      calendarItems: (state.calendarItems || [])
        .filter((item) => item.ownerId === user.id)
        .sort((left, right) => left.startsAt - right.startsAt),
      supportTickets: (state.supportTickets || [])
        .filter((ticket) => ticket.organizerId === user.id)
        .sort((left, right) => right.updatedAt - left.updatedAt),
      announcements: (state.announcements || [])
        .map((item) => {
          const { hiddenBy, ...announcement } = item;
          return {
            ...announcement,
            important: Boolean(item.important),
            seen: (item.seenBy || []).includes(user.id),
            hidden: (hiddenBy || []).includes(user.id),
          };
        })
        .sort((left, right) => right.createdAt - left.createdAt),
      venues: (state.venues || []).map(venueDetails),
      countryCodes: UN_MEMBER_COUNTRY_CODES,
      venueRequests: (state.venueRequests || [])
        .filter((item) => item.organizerId === user.id)
        .sort((left, right) => right.updatedAt - left.updatedAt),
      affiliationCodes: (state.affiliationCodes || []).map(({ id, code, name }) => ({ id, code, name })),
      officialMeetPolicy: String(state.officialMeetPolicy || ''),
      raceApplications: (state.raceApplications || [])
        .filter((item) => item.organizerId === user.id)
        .sort((left, right) => right.createdAt - left.createdAt),
    });
  }

  if (pathname === '/api/organizer/race-applications' && request.method === 'POST') {
    if (user?.role !== 'organizer') return reply(statusForUser(user), { error: '運営者としてログインしてください' });
    const body = await requestBody(request);
    const title = String(body?.title || '').trim().slice(0, 80);
    const date = String(body?.date || '').trim().slice(0, 10);
    const venue = String(body?.venue || '').trim().slice(0, 80);
    const reason = String(body?.reason || '').trim().slice(0, 2000);
    if (!title || (date && !/^\d{4}-\d{2}-\d{2}$/.test(date)) || reason.length < 20) {
      return reply(400, { error: '大会名と20文字以上の申請理由を入力してください' });
    }
    if (body?.acceptedCriteria !== true) return reply(400, { error: '公式大会の基準を確認して同意してください' });
    return transact(env, (state) => {
      const criteria = String(state.officialMeetPolicy || '').trim();
      if (!criteria) return reply(409, { error: '管理者が公式大会の申請基準を設定するまで申請できません' });
      state.raceApplications ||= [];
      if (state.raceApplications.some((item) => item.organizerId === user.id && item.status === 'pending'
        && item.title === title && item.date === date)) {
        return reply(409, { error: '同じ大会の申請がすでに審査中です' });
      }
      const application = {
        id: crypto.randomUUID(),
        organizerId: user.id,
        title,
        date,
        venue,
        reason,
        criteriaAtSubmission: criteria,
        status: 'pending',
        adminNote: '',
        createdAt: Date.now(),
        updatedAt: Date.now(),
      };
      state.raceApplications.push(application);
      const created = reply(201, { application });
      created.changed = true;
      return created;
    });
  }

  if (pathname === '/api/organizer/venue-requests' && request.method === 'POST') {
    if (user?.role !== 'organizer') return reply(statusForUser(user), { error: '運営者としてログインしてください' });
    const body = await requestBody(request);
    const countryCode = String(body?.countryCode || '').toUpperCase();
    const name = typeof body?.name === 'string' ? body.name.trim().slice(0, 100) : '';
    const location = typeof body?.location === 'string' ? body.location.trim().slice(0, 150) : '';
    const website = typeof body?.website === 'string' ? body.website.trim().slice(0, 500) : '';
    const reason = typeof body?.reason === 'string' ? body.reason.trim().slice(0, 2000) : '';
    const raceId = typeof body?.raceId === 'string' && body.raceId ? body.raceId : null;
    if (!UN_MEMBER_COUNTRY_CODES.includes(countryCode) || !name || !location || reason.length < 20) {
      return reply(400, { error: '国、会場名、所在地、20文字以上の申請理由を入力してください' });
    }
    let parsedWebsite;
    try {
      parsedWebsite = new URL(website);
    } catch {
      return reply(400, { error: '会場の公式情報URLを入力してください' });
    }
    if (parsedWebsite.protocol !== 'https:' || !parsedWebsite.hostname || parsedWebsite.username || parsedWebsite.password) {
      return reply(400, { error: '公式情報URLには認証情報のないHTTPSアドレスを入力してください' });
    }
    const country = countryDisplayNames.of(countryCode);
    return transact(env, (state) => {
      const race = raceId ? state.races[raceId] : null;
      if (raceId && (!race || !canManageRace(user, race))) return reply(403, { error: '申請に紐づける担当大会を選択してください' });
      state.venues ||= [];
      state.venueRequests ||= [];
      const venueIdentity = { countryCode, name, location };
      if (state.venues.some((venue) => matchesVenue(venue, venueIdentity))) {
        return reply(409, { error: 'この会場はすでに登録されています。大会作成フォームの候補から選択してください' });
      }
      if (state.venueRequests.some((item) => item.status === 'pending' && matchesVenue(item, venueIdentity))) {
        return reply(409, { error: '同じ会場の申請がすでに審査中です' });
      }
      const now = Date.now();
      const venueRequest = {
        id: crypto.randomUUID(),
        organizerId: user.id,
        raceId,
        raceTitle: race?.title || '大会未指定',
        countryCode,
        country,
        name,
        location,
        website: parsedWebsite.href,
        reason,
        status: 'pending',
        adminNote: '',
        createdAt: now,
        updatedAt: now,
      };
      state.venueRequests.push(venueRequest);
      const created = reply(201, { venueRequest });
      created.changed = true;
      return created;
    });
  }

  if (pathname === '/api/support' && request.method === 'POST') {
    if (user?.role !== 'organizer') return reply(statusForUser(user), { error: 'お問い合わせには運営者ログインが必要です' });
    const body = await requestBody(request);
    const subject = String(body.subject || '').trim().slice(0, 120);
    const message = String(body.message || '').trim().slice(0, 3000);
    const type = body.type === 'password' ? 'password' : 'question';
    if (!subject || !message) return reply(400, { error: '件名とお問い合わせ内容を入力してください' });
    return transact(env, (state) => {
      state.supportTickets ||= [];
      const now = Date.now();
      const ticket = {
        id: crypto.randomUUID(),
        organizerId: user.id,
        type,
        subject,
        status: 'open',
        messages: [{ id: crypto.randomUUID(), senderId: user.id, senderRole: 'organizer', body: message, createdAt: now }],
        createdAt: now,
        updatedAt: now,
      };
      state.supportTickets.push(ticket);
      const created = reply(201, { ticket });
      created.changed = true;
      return created;
    });
  }

  const supportMessageMatch = pathname.match(/^\/api\/support\/([0-9a-f-]{36})\/messages$/i);
  if (supportMessageMatch && request.method === 'POST') {
    if (!user || !['organizer', 'admin'].includes(user.role)) return reply(statusForUser(user), { error: 'ログインしてください' });
    const body = await requestBody(request);
    const message = String(body.message || '').trim().slice(0, 3000);
    if (!message) return reply(400, { error: '返信内容を入力してください' });
    return transact(env, (state) => {
      const ticket = (state.supportTickets || []).find((item) => item.id === supportMessageMatch[1]);
      if (!ticket) return reply(404, { error: 'お問い合わせが見つかりません' });
      if (user.role === 'organizer' && ticket.organizerId !== user.id) {
        return reply(403, { error: 'このお問い合わせに返信する権限がありません' });
      }
      const now = Date.now();
      ticket.messages.push({
        id: crypto.randomUUID(),
        senderId: user.id,
        senderRole: user.role,
        body: message,
        createdAt: now,
      });
      ticket.updatedAt = now;
      ticket.status = user.role === 'admin' ? 'answered' : 'open';
      const updated = reply(200, { ticket });
      updated.changed = true;
      return updated;
    });
  }

  const announcementReadMatch = pathname.match(/^\/api\/organizer\/announcements\/([0-9a-f-]{36})\/read$/i);
  if (announcementReadMatch && request.method === 'POST') {
    if (user?.role !== 'organizer') return reply(statusForUser(user), { error: '運営者としてログインしてください' });
    return transact(env, (state) => {
      const announcement = (state.announcements || []).find((item) => item.id === announcementReadMatch[1]);
      if (!announcement) return reply(404, { error: 'お知らせが見つかりません' });
      announcement.seenBy ||= [];
      if (!announcement.seenBy.includes(user.id)) announcement.seenBy.push(user.id);
      const seen = reply(200, { ok: true });
      seen.changed = true;
      return seen;
    });
  }

  const announcementVisibilityMatch = pathname.match(/^\/api\/organizer\/announcements\/([0-9a-f-]{36})\/(hide|restore)$/i);
  if (announcementVisibilityMatch && request.method === 'POST') {
    if (user?.role !== 'organizer') return reply(statusForUser(user), { error: '運営者としてログインしてください' });
    return transact(env, (state) => {
      const announcement = (state.announcements || []).find((item) => item.id === announcementVisibilityMatch[1]);
      if (!announcement) return reply(404, { error: 'お知らせが見つかりません' });
      announcement.hiddenBy ||= [];
      const isHidden = announcementVisibilityMatch[2] === 'hide';
      if (isHidden && !announcement.hiddenBy.includes(user.id)) announcement.hiddenBy.push(user.id);
      if (!isHidden) announcement.hiddenBy = announcement.hiddenBy.filter((userId) => userId !== user.id);
      const updated = reply(200, { ok: true, hidden: isHidden });
      updated.changed = true;
      return updated;
    });
  }

  const publicTeamMatch = pathname.match(/^\/api\/teams\/([0-9a-f-]{36})$/i);
  if (publicTeamMatch && request.method === 'GET') {
    const { state } = await loadState(env);
    const team = (state.teams || []).find((item) => item.id === publicTeamMatch[1]);
    if (!team) return reply(404, { error: 'チームページが見つかりません' });
    return reply(200, { team: publicTeamDetails(team) });
  }

  if (pathname === '/api/organizer/teams' && request.method === 'GET') {
    if (user?.role !== 'organizer' && !isFullAdmin(user)) return reply(statusForUser(user), { error: '運営者または管理者としてログインしてください' });
    const { state } = await loadState(env);
    return reply(200, (state.teams || [])
      .filter((team) => isFullAdmin(user) || team.ownerId === user.id)
      .map((team) => ({ ...team, ...teamProfileFields(team), shortName: team.shortName || '', memberCount: (team.members || []).length })));
  }

  if (pathname === '/api/organizer/teams' && request.method === 'POST') {
    if (user?.role !== 'organizer' && !isFullAdmin(user)) return reply(statusForUser(user), { error: '運営者または管理者としてログインしてください' });
    const body = await requestBody(request);
    const name = typeof body?.name === 'string' ? body.name.trim().slice(0, 100) : '';
    const shortName = typeof body?.shortName === 'string' ? body.shortName.trim().slice(0, 40) : '';
    const region = typeof body?.region === 'string' ? body.region.trim().slice(0, 100) : '';
    const affiliation = typeof body?.affiliation === 'string' ? body.affiliation.trim().slice(0, 100) : '';
    const affiliationCodeId = typeof body?.affiliationCodeId === 'string' ? body.affiliationCodeId.trim() : '';
    const description = typeof body?.description === 'string' ? body.description.trim().slice(0, 1000) : '';
    if (!name) return reply(400, { error: 'チーム名を入力してください' });
    const profileFields = teamProfileFields({ region, affiliation });
    return transact(env, (state) => {
      const affiliationCode = (state.affiliationCodes || []).find((item) => item.id === affiliationCodeId);
      if (affiliationCodeId && !affiliationCode) return reply(400, { error: '所属コードを選び直してください' });
      state.teams ||= [];
      const team = {
        id: crypto.randomUUID(),
        ownerId: user.id,
        name,
        shortName,
        ...profileFields,
        affiliation: affiliationCode?.name || profileFields.affiliation,
        affiliationCodeId: affiliationCode?.id || '',
        affiliationCode: affiliationCode?.code || '',
        description,
        members: [],
        createdAt: Date.now(),
        updatedAt: Date.now(),
      };
      state.teams.push(team);
      const created = reply(201, { team: { ...team, memberCount: 0 } });
      created.changed = true;
      return created;
    });
  }

  const organizerTeamMatch = pathname.match(/^\/api\/organizer\/teams\/([0-9a-f-]{36})$/i);
  if (organizerTeamMatch && request.method === 'PATCH') {
    if (user?.role !== 'organizer' && !isFullAdmin(user)) return reply(statusForUser(user), { error: '運営者または管理者としてログインしてください' });
    const body = await requestBody(request);
    const name = typeof body?.name === 'string' ? body.name.trim().slice(0, 100) : '';
    const shortName = typeof body?.shortName === 'string' ? body.shortName.trim().slice(0, 40) : '';
    const region = typeof body?.region === 'string' ? body.region.trim().slice(0, 100) : '';
    const affiliation = typeof body?.affiliation === 'string' ? body.affiliation.trim().slice(0, 100) : '';
    const affiliationCodeId = typeof body?.affiliationCodeId === 'string' ? body.affiliationCodeId.trim() : '';
    const description = typeof body?.description === 'string' ? body.description.trim().slice(0, 1000) : '';
    if (!name) return reply(400, { error: 'チーム名を入力してください' });
    return transact(env, (state) => {
      const team = (state.teams || []).find((item) => item.id === organizerTeamMatch[1]);
      if (!team) return reply(404, { error: 'チームが見つかりません' });
      if (!isFullAdmin(user) && team.ownerId !== user.id) return reply(403, { error: 'このチームを編集する権限がありません' });
      const affiliationCode = (state.affiliationCodes || []).find((item) => item.id === affiliationCodeId);
      if (affiliationCodeId && !affiliationCode) return reply(400, { error: '所属コードを選び直してください' });
      team.name = name;
      team.shortName = shortName;
      team.region = region;
      team.affiliation = affiliationCode?.name || affiliation;
      team.affiliationCodeId = affiliationCode?.id || '';
      team.affiliationCode = affiliationCode?.code || '';
      team.description = description;
      team.updatedAt = Date.now();
      const updated = reply(200, { team: { ...team, memberCount: (team.members || []).length } });
      updated.changed = true;
      return updated;
    });
  }

  const organizerTeamMembersMatch = pathname.match(/^\/api\/organizer\/teams\/([0-9a-f-]{36})\/members$/i);
  if (organizerTeamMembersMatch && request.method === 'POST') {
    if (user?.role !== 'organizer' && !isFullAdmin(user)) return reply(statusForUser(user), { error: '運営者または管理者としてログインしてください' });
    const body = await requestBody(request);
    const fields = teamMemberFields(body);
    if (!fields) return reply(400, { error: '氏名・登録区分と本人または保護者の掲載同意を確認してください' });
    if (body.photoData && !fields.photoConsent) return reply(400, { error: '顔写真を掲載するには写真の公開同意が必要です' });
    const { state: initial } = await loadState(env);
    const initialTeam = (initial.teams || []).find((item) => item.id === organizerTeamMembersMatch[1]);
    if (!initialTeam) return reply(404, { error: 'チームが見つかりません' });
    if (!isFullAdmin(user) && initialTeam.ownerId !== user.id) return reply(403, { error: 'このチームを編集する権限がありません' });
    const photo = body.photoData ? await uploadTeamPhoto(env, body.photoData) : null;
    try {
      const created = await transact(env, (state) => {
        const team = (state.teams || []).find((item) => item.id === organizerTeamMembersMatch[1]);
        if (!team) return reply(404, { error: 'チームが見つかりません' });
        if (!isFullAdmin(user) && team.ownerId !== user.id) return reply(403, { error: 'このチームを編集する権限がありません' });
        team.members ||= [];
        const member = {
          id: crypto.randomUUID(),
          ...fields,
          photoKey: photo?.key || '',
          photoUrl: photo?.url || '',
          createdAt: Date.now(),
          updatedAt: Date.now(),
        };
        team.members.push(member);
        team.updatedAt = Date.now();
        const response = reply(201, { member: publicTeamDetails(team).members.find((item) => item.id === member.id) });
        response.changed = true;
        return response;
      });
      if (created.status >= 400 && photo) {
        created.body.warning = await removeTeamPhotos(env, [photo.key]);
      }
      return created;
    } catch (error) {
      if (photo) await removeTeamPhotos(env, [photo.key]);
      throw error;
    }
  }

  const organizerTeamMemberMatch = pathname.match(/^\/api\/organizer\/teams\/([0-9a-f-]{36})\/members\/([0-9a-f-]{36})$/i);
  if (organizerTeamMemberMatch && request.method === 'PATCH') {
    if (user?.role !== 'organizer' && !isFullAdmin(user)) return reply(statusForUser(user), { error: '運営者または管理者としてログインしてください' });
    const body = await requestBody(request);
    const fields = teamMemberFields(body);
    if (!fields) return reply(400, { error: '氏名・登録区分と本人または保護者の掲載同意を確認してください' });
    if (body.photoData && !fields.photoConsent) return reply(400, { error: '顔写真を掲載するには写真の公開同意が必要です' });
    const { state: initial } = await loadState(env);
    const initialTeam = (initial.teams || []).find((item) => item.id === organizerTeamMemberMatch[1]);
    const initialMember = initialTeam?.members?.find((item) => item.id === organizerTeamMemberMatch[2]);
    if (!initialTeam || !initialMember) return reply(404, { error: '所属メンバーが見つかりません' });
    if (!isFullAdmin(user) && initialTeam.ownerId !== user.id) return reply(403, { error: 'このチームを編集する権限がありません' });
    const photo = body.photoData ? await uploadTeamPhoto(env, body.photoData) : null;
    const removePhoto = body.removePhoto === true || !fields.photoConsent;
    try {
      const updated = await transact(env, (state) => {
        const team = (state.teams || []).find((item) => item.id === organizerTeamMemberMatch[1]);
        const member = team?.members?.find((item) => item.id === organizerTeamMemberMatch[2]);
        if (!team || !member) return reply(404, { error: '所属メンバーが見つかりません' });
        if (!isFullAdmin(user) && team.ownerId !== user.id) return reply(403, { error: 'このチームを編集する権限がありません' });
        const previousPhotoKey = member.photoKey;
        Object.assign(member, fields, { updatedAt: Date.now() });
        if (photo) {
          member.photoKey = photo.key;
          member.photoUrl = photo.url;
        } else if (removePhoto) {
          member.photoKey = '';
          member.photoUrl = '';
        }
        team.updatedAt = Date.now();
        const response = reply(200, { member: publicTeamDetails(team).members.find((item) => item.id === member.id) });
        response.changed = true;
        response.photoKeyToDelete = previousPhotoKey !== member.photoKey ? previousPhotoKey : '';
        return response;
      });
      if (updated.status >= 400 && photo) {
        updated.body.warning = await removeTeamPhotos(env, [photo.key]);
      } else if (updated.photoKeyToDelete) {
        updated.body.warning = await removeTeamPhotos(env, [updated.photoKeyToDelete]);
      }
      return updated;
    } catch (error) {
      if (photo) await removeTeamPhotos(env, [photo.key]);
      throw error;
    }
  }

  if (organizerTeamMemberMatch && request.method === 'DELETE') {
    if (user?.role !== 'organizer' && !isFullAdmin(user)) return reply(statusForUser(user), { error: '運営者または管理者としてログインしてください' });
    const deleted = await transact(env, (state) => {
      const team = (state.teams || []).find((item) => item.id === organizerTeamMemberMatch[1]);
      const member = team?.members?.find((item) => item.id === organizerTeamMemberMatch[2]);
      if (!team || !member) return reply(404, { error: '所属メンバーが見つかりません' });
      if (!isFullAdmin(user) && team.ownerId !== user.id) return reply(403, { error: 'このチームを編集する権限がありません' });
      team.members = team.members.filter((item) => item.id !== member.id);
      team.updatedAt = Date.now();
      const response = reply(200, { ok: true });
      response.changed = true;
      response.photoKeysToDelete = member.photoKey ? [member.photoKey] : [];
      return response;
    });
    deleted.body.warning = await removeTeamPhotos(env, deleted.photoKeysToDelete || []);
    return deleted;
  }

  const organizerTeamDeleteMatch = pathname.match(/^\/api\/organizer\/teams\/([0-9a-f-]{36})$/i);
  if (organizerTeamDeleteMatch && request.method === 'DELETE') {
    if (user?.role !== 'organizer' && !isFullAdmin(user)) return reply(statusForUser(user), { error: '運営者または管理者としてログインしてください' });
    const deleted = await transact(env, (state) => {
      const index = (state.teams || []).findIndex((item) => item.id === organizerTeamDeleteMatch[1]);
      if (index < 0) return reply(404, { error: 'チームが見つかりません' });
      const team = state.teams[index];
      if (!isFullAdmin(user) && team.ownerId !== user.id) return reply(403, { error: 'このチームを削除する権限がありません' });
      state.teams.splice(index, 1);
      const response = reply(200, { ok: true });
      response.changed = true;
      response.photoKeysToDelete = (team.members || []).map((member) => member.photoKey).filter(Boolean);
      return response;
    });
    deleted.body.warning = await removeTeamPhotos(env, deleted.photoKeysToDelete || []);
    return deleted;
  }

  if (pathname === '/api/admin/summary' && request.method === 'GET') {
    if (user?.role !== 'admin') return reply(statusForUser(user), { error: '管理者専用です' });
    const { state } = await loadState(env);
    const isSubadmin = Boolean(user.isSubadmin);
    const permissions = isSubadmin ? user.permissions || [] : [];
    const canAccess = (permission) => !isSubadmin || permissions.includes(permission);
    const organizers = state.accounts.users.filter((item) => item.role === 'organizer');
    const admins = state.accounts.users.filter((item) => item.role === 'admin');
    const races = Object.values(state.races);
    return reply(200, {
      admin: accountLabel(state.accounts, user.id),
      isSubadmin,
      permissions,
      teams: canAccess('teams') ? (state.teams || []).map((team) => ({
        id: team.id,
        name: team.name,
        shortName: team.shortName || '',
        ...teamProfileFields(team),
        description: team.description,
        publicPath: `/teams/${team.id}`,
        owner: accountLabel(state.accounts, team.ownerId),
        members: (team.members || []).map((member) => ({
          id: member.id,
          name: member.name,
          nameKana: member.nameKana || '',
          memberType: member.memberType,
          gradeCategory: member.gradeCategory,
          events: member.events,
          personalBests: member.personalBests,
          competitionHistory: member.competitionHistory,
          bio: member.bio,
          consentConfirmed: Boolean(member.consentConfirmed),
          photoConsent: Boolean(member.photoConsent),
          photoUrl: member.photoConsent ? member.photoUrl : '',
        })),
        createdAt: team.createdAt,
        updatedAt: team.updatedAt,
      })) : [],
      affiliationCodes: canAccess('teams') ? (state.affiliationCodes || []).map(({ id, code, name, createdAt }) => ({ id, code, name, createdAt })) : [],
      admins: isSubadmin ? [] : admins.map(({ id, name, email, affiliation, isSubadmin: subadmin, createdAt }) => ({
        id,
        name,
        email,
        affiliation: affiliation || '',
        isSubadmin: Boolean(subadmin),
        createdAt,
        isPrimary: email === String(env.ADMIN_EMAIL || '').trim().toLowerCase(),
      })),
      organizerCount: canAccess('organizers') ? organizers.length : 0,
      raceCount: canAccess('races') ? races.length : 0,
      officialMeetPolicy: isSubadmin ? '' : String(state.officialMeetPolicy || ''),
      calendarItems: (state.calendarItems || [])
        .filter((item) => !isSubadmin || item.ownerId === user.id)
        .map((item) => ({ ...item, owner: accountLabel(state.accounts, item.ownerId) }))
        .sort((left, right) => left.startsAt - right.startsAt),
      raceApplications: isSubadmin ? [] : (state.raceApplications || [])
        .map((item) => ({
          ...item,
          organizer: accountLabel(state.accounts, item.organizerId),
        }))
        .sort((left, right) => right.createdAt - left.createdAt),
      organizers: canAccess('organizers') ? organizers.map(({ id, name, email, affiliation, createdAt }) => ({
        id,
        name,
        email,
        affiliation: affiliation || '',
        createdAt,
        ownedRaceCount: races.filter((race) => race.ownerId === id).length,
        collaborationCount: races.filter((race) => (race.collaborationGroup?.memberIds || []).includes(id)).length,
      })) : [],
      races: canAccess('races') ? races.map((race) => ({
        id: race.id,
        type: race.type || 'local',
        publicPath: `/r/${race.id}`,
        title: race.title,
        owner: accountLabel(state.accounts, race.ownerId),
        collaborators: groupDetails(race, state.accounts)?.members || [],
        createdAt: race.createdAt,
      })) : [],
      auditLog: canAccess('audit') ? (state.auditLog || []).slice(-100).reverse().map((entry) => ({
        ...entry,
        actor: accountLabel(state.accounts, entry.actorId),
      })) : [],
      teamAuditLog: canAccess('teams') ? (state.teamAuditLog || []).slice(0, 100).map((entry) => ({
        ...entry,
        actor: accountLabel(state.accounts, entry.actorId),
      })) : [],
      supportTickets: canAccess('support') ? (state.supportTickets || [])
        .map((ticket) => ({
          ...ticket,
          organizer: accountLabel(state.accounts, ticket.organizerId),
        }))
        .sort((left, right) => right.updatedAt - left.updatedAt) : [],
      announcements: canAccess('announcements') ? (state.announcements || [])
        .map((item) => ({ ...item, important: Boolean(item.important) }))
        .sort((left, right) => right.createdAt - left.createdAt) : [],
      venues: canAccess('venues') ? (state.venues || []).map(venueDetails) : [],
      countryCodes: canAccess('venues') ? UN_MEMBER_COUNTRY_CODES : [],
      venueRequests: canAccess('venues') ? (state.venueRequests || [])
        .map((item) => ({
          ...item,
          organizer: accountLabel(state.accounts, item.organizerId),
          raceTitle: state.races[item.raceId]?.title || item.raceTitle || '削除済み大会',
        }))
        .sort((left, right) => right.updatedAt - left.updatedAt) : [],
      maintenance: isSubadmin
        ? { enabled: false, message: DEFAULT_MAINTENANCE_MESSAGE }
        : maintenanceStatus(state),
    });
  }

  if (pathname === '/api/admin/maintenance' && request.method === 'POST') {
    if (user?.role !== 'admin') return reply(statusForUser(user), { error: '管理者専用です' });
    const body = await requestBody(request);
    if (typeof body?.enabled !== 'boolean') return reply(400, { error: 'メンテナンス状態を指定してください' });
    const message = typeof body.message === 'string' && body.message.trim()
      ? body.message.trim().slice(0, 500)
      : DEFAULT_MAINTENANCE_MESSAGE;
    return transact(env, (state) => {
      state.maintenance = { enabled: body.enabled, message };
      const updated = reply(200, { maintenance: maintenanceStatus(state) });
      updated.changed = true;
      return updated;
    });
  }

  if (pathname === '/api/admin/profile' && request.method === 'PATCH') {
    if (user?.role !== 'admin') return reply(statusForUser(user), { error: '管理者専用です' });
    const body = await requestBody(request);
    const name = typeof body?.name === 'string' ? body.name.trim().slice(0, 80) : '';
    if (!name) return reply(400, { error: '管理者名を入力してください' });
    return transact(env, (state) => {
      const admin = state.accounts.users.find((item) => item.id === user.id && item.role === 'admin');
      if (!admin) return reply(404, { error: '管理者アカウントが見つかりません' });
      admin.name = name;
      const updated = reply(200, { admin: accountLabel(state.accounts, admin.id) });
      updated.changed = true;
      return updated;
    });
  }

  if (pathname === '/api/admin/admins' && request.method === 'POST') {
    if (user?.role !== 'admin') return reply(statusForUser(user), { error: '管理者専用です' });
    const body = await requestBody(request);
    const name = typeof body?.name === 'string' ? body.name.trim().slice(0, 80) : '';
    const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
    if (!name || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return reply(400, { error: '管理者名と正しいメールアドレスを入力してください' });
    }
    const temporaryPassword = randomHex(12);
    const salt = randomHex(16);
    const passwordHash = await hashPassword(temporaryPassword, salt);
    return transact(env, (state) => {
      if (state.accounts.users.some((item) => item.email.toLowerCase() === email)) {
        return reply(409, { error: 'このメールアドレスは登録済みです' });
      }
      const admin = {
        id: crypto.randomUUID(),
        name,
        email,
        role: 'admin',
        salt,
        passwordHash,
        hashIterations: PASSWORD_ITERATIONS,
        mustChangePassword: true,
        createdAt: Date.now(),
      };
      state.accounts.users.push(admin);
      const created = reply(201, {
        admin: { id: admin.id, name, email, createdAt: admin.createdAt, isPrimary: false },
        temporaryPassword,
      });
      created.changed = true;
      return created;
    });
  }

  if (pathname === '/api/admin/subadmins' && request.method === 'POST') {
    if (user?.role !== 'admin') return reply(statusForUser(user), { error: '管理者専用です' });
    const body = await requestBody(request);
    const name = typeof body?.name === 'string' ? body.name.trim().slice(0, 80) : '';
    const affiliation = typeof body?.affiliation === 'string' ? body.affiliation.trim().slice(0, 120) : '';
    const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
    if (!name || !affiliation || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return reply(400, { error: '氏名・所属・正しいメールアドレスを入力してください' });
    }
    const temporaryPassword = randomHex(12);
    const salt = randomHex(16);
    const passwordHash = await hashPassword(temporaryPassword, salt);
    return transact(env, (state) => {
      if (state.accounts.users.some((item) => item.email.toLowerCase() === email)) {
        return reply(409, { error: 'このメールアドレスは登録済みです' });
      }
      const subadmin = {
        id: crypto.randomUUID(),
        name,
        affiliation,
        email,
        role: 'admin',
        isSubadmin: true,
        permissions: SUBADMIN_PERMISSIONS,
        salt,
        passwordHash,
        hashIterations: PASSWORD_ITERATIONS,
        mustChangePassword: true,
        createdAt: Date.now(),
      };
      state.accounts.users.push(subadmin);
      const created = reply(201, {
        subadmin: {
          id: subadmin.id,
          name,
          affiliation,
          email,
          isSubadmin: true,
          createdAt: subadmin.createdAt,
        },
        temporaryPassword,
      });
      created.changed = true;
      return created;
    });
  }

  const adminMatch = pathname.match(/^\/api\/admin\/admins\/([0-9a-f-]{36})$/i);
  if (adminMatch && request.method === 'PATCH') {
    if (user?.role !== 'admin') return reply(statusForUser(user), { error: '管理者専用です' });
    const body = await requestBody(request);
    const name = typeof body?.name === 'string' ? body.name.trim().slice(0, 80) : '';
    const affiliation = typeof body?.affiliation === 'string' ? body.affiliation.trim().slice(0, 120) : '';
    const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
    if (!name || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return reply(400, { error: '管理者名と正しいメールアドレスを入力してください' });
    }
    return transact(env, (state) => {
      const admin = state.accounts.users.find((item) => item.id === adminMatch[1] && item.role === 'admin');
      if (!admin) return reply(404, { error: '管理者アカウントが見つかりません' });
      const primaryEmail = String(env.ADMIN_EMAIL || '').trim().toLowerCase();
      if (admin.email === primaryEmail && email !== admin.email) {
        return reply(403, { error: '初期管理者のメールアドレスはGitHub Secretから変更してください' });
      }
      if (state.accounts.users.some((item) => item.id !== admin.id && item.email.toLowerCase() === email)) {
        return reply(409, { error: 'このメールアドレスは登録済みです' });
      }
      const emailChanged = email !== admin.email;
      admin.name = name;
      admin.email = email;
      if (admin.isSubadmin) {
        if (!affiliation) return reply(400, { error: 'サブ管理者の所属を入力してください' });
        admin.affiliation = affiliation;
      } else if (typeof body?.affiliation === 'string') {
        admin.affiliation = affiliation;
      }
      if (emailChanged) {
        for (const [sessionId, session] of Object.entries(state.accounts.sessions)) {
          if (session.userId === admin.id && sessionId !== tokenHash) delete state.accounts.sessions[sessionId];
        }
      }
      const updated = reply(200, {
        admin: {
          id: admin.id,
          name: admin.name,
          affiliation: admin.affiliation || '',
          email: admin.email,
          createdAt: admin.createdAt,
          isPrimary: admin.email === primaryEmail,
        },
      });
      updated.changed = true;
      return updated;
    });
  }

  if (pathname === '/api/admin/organizers' && request.method === 'POST') {
    if (user?.role !== 'admin') return reply(statusForUser(user), { error: '管理者専用です' });
    const body = await requestBody(request);
    const name = typeof body?.name === 'string' ? body.name.trim().slice(0, 60) : '';
    const affiliation = typeof body?.affiliation === 'string' ? body.affiliation.trim().slice(0, 120) : '';
    const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
    if (!name || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return reply(400, { error: '運営者名と正しいメールアドレスを入力してください' });
    }
    const temporaryPassword = randomHex(12);
    const salt = randomHex(16);
    const passwordHash = await hashPassword(temporaryPassword, salt);
    return transact(env, (state) => {
      if (state.accounts.users.some((item) => item.email.toLowerCase() === email)) {
        return reply(409, { error: 'このメールアドレスは登録済みです' });
      }
      const organizer = {
        id: crypto.randomUUID(),
        name,
        affiliation,
        email,
        role: 'organizer',
        salt,
        passwordHash,
        hashIterations: PASSWORD_ITERATIONS,
        mustChangePassword: true,
        createdAt: Date.now(),
      };
      state.accounts.users.push(organizer);
      const created = reply(201, {
        organizer: { id: organizer.id, name, affiliation, email, createdAt: organizer.createdAt },
        temporaryPassword,
      });
      created.changed = true;
      return created;
    });
  }

  const organizerUpdateMatch = pathname.match(/^\/api\/admin\/organizers\/([0-9a-f-]{36})$/i);
  if (organizerUpdateMatch && request.method === 'PATCH') {
    if (user?.role !== 'admin') return reply(statusForUser(user), { error: '管理者専用です' });
    const body = await requestBody(request);
    const name = typeof body?.name === 'string' ? body.name.trim().slice(0, 60) : '';
    const affiliation = typeof body?.affiliation === 'string' ? body.affiliation.trim().slice(0, 120) : '';
    const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
    if (!name || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return reply(400, { error: '運営者名と正しいメールアドレスを入力してください' });
    }
    return transact(env, (state) => {
      const organizer = state.accounts.users.find((item) => item.id === organizerUpdateMatch[1] && item.role === 'organizer');
      if (!organizer) return reply(404, { error: '運営者アカウントが見つかりません' });
      if (state.accounts.users.some((item) => item.id !== organizer.id && item.email.toLowerCase() === email)) {
        return reply(409, { error: 'このメールアドレスは登録済みです' });
      }
      const emailChanged = email !== organizer.email;
      organizer.name = name;
      organizer.affiliation = affiliation;
      organizer.email = email;
      if (emailChanged) {
        for (const [sessionId, session] of Object.entries(state.accounts.sessions)) {
          if (session.userId === organizer.id) delete state.accounts.sessions[sessionId];
        }
      }
      const updated = reply(200, {
        organizer: { id: organizer.id, name: organizer.name, affiliation: organizer.affiliation, email: organizer.email, createdAt: organizer.createdAt },
      });
      updated.changed = true;
      return updated;
    });
  }

  if (pathname === '/api/admin/venues' && request.method === 'POST') {
    if (user?.role !== 'admin') return reply(statusForUser(user), { error: '管理者専用です' });
    const body = await requestBody(request);
    const countryCode = String(body?.countryCode || '').toUpperCase()
      || (body?.type === 'domestic' ? 'JP' : '');
    const name = typeof body?.name === 'string' ? body.name.trim().slice(0, 100) : '';
    const location = typeof body?.location === 'string' ? body.location.trim().slice(0, 150) : '';
    const address = typeof body?.address === 'string' ? body.address.trim().slice(0, 200) : '';
    if (!UN_MEMBER_COUNTRY_CODES.includes(countryCode) || !name) {
      return reply(400, { error: '国連加盟国と会場名を指定してください' });
    }
    return transact(env, (state) => {
      state.venues ||= [];
      const venueIdentity = { countryCode, name, location };
      if (state.venues.some((item) => matchesVenue(item, venueIdentity))) {
        return reply(409, { error: '同じ国・所在地・会場名がすでに登録されています' });
      }
      const id = crypto.randomUUID();
      const venue = {
        id,
        ...venueIdentity,
        sokuhoCode: venueCodeFor({ id }),
        address,
        country: countryDisplayNames.of(countryCode),
        createdAt: Date.now(),
      };
      state.venues.push(venue);
      const created = reply(201, { venue });
      created.changed = true;
      return created;
    });
  }

  const venueMatch = pathname.match(/^\/api\/admin\/venues\/([0-9a-f-]{36})$/i);
  if (venueMatch && request.method === 'PATCH') {
    if (user?.role !== 'admin') return reply(statusForUser(user), { error: '管理者専用です' });
    const body = await requestBody(request);
    const countryCode = String(body?.countryCode || '').toUpperCase();
    const name = typeof body?.name === 'string' ? body.name.trim().slice(0, 100) : '';
    const location = typeof body?.location === 'string' ? body.location.trim().slice(0, 150) : '';
    const address = typeof body?.address === 'string' ? body.address.trim().slice(0, 200) : '';
    if (!UN_MEMBER_COUNTRY_CODES.includes(countryCode) || !name) {
      return reply(400, { error: '国連加盟国と会場名を指定してください' });
    }
    return transact(env, (state) => {
      state.venues ||= [];
      const venue = state.venues.find((item) => item.id === venueMatch[1]);
      if (!venue) return reply(404, { error: '会場が見つかりません' });
      const venueIdentity = { countryCode, name, location };
      if (state.venues.some((item) => item.id !== venue.id && matchesVenue(item, venueIdentity))) {
        return reply(409, { error: '同じ国・所在地・会場名がすでに登録されています' });
      }
      Object.assign(venue, venueIdentity, {
        address,
        country: countryDisplayNames.of(countryCode),
        sokuhoCode: venueCodeFor(venue),
        updatedAt: Date.now(),
      });
      const updated = reply(200, { venue: venueDetails(venue) });
      updated.changed = true;
      return updated;
    });
  }

  const venueRequestMatch = pathname.match(/^\/api\/admin\/venue-requests\/([0-9a-f-]{36})$/i);
  if (venueRequestMatch && request.method === 'PATCH') {
    if (user?.role !== 'admin') return reply(statusForUser(user), { error: '管理者専用です' });
    const body = await requestBody(request);
    const status = body?.status;
    const adminNote = typeof body?.adminNote === 'string' ? body.adminNote.trim().slice(0, 1000) : '';
    if (!['approved', 'rejected'].includes(status)) return reply(400, { error: '審査結果を選択してください' });
    if (status === 'rejected' && !adminNote) return reply(400, { error: '却下理由を入力してください' });
    return transact(env, (state) => {
      state.venueRequests ||= [];
      state.venues ||= [];
      const venueRequest = state.venueRequests.find((item) => item.id === venueRequestMatch[1]);
      if (!venueRequest) return reply(404, { error: '会場申請が見つかりません' });
      if (venueRequest.status !== 'pending') return reply(409, { error: 'この申請は審査済みです' });
      let venue = state.venues.find((item) => matchesVenue(item, venueRequest));
      if (status === 'approved' && !venue) {
        const id = crypto.randomUUID();
        venue = {
          id,
          sokuhoCode: venueCodeFor({ id }),
          countryCode: venueRequest.countryCode,
          country: venueRequest.country,
          location: venueRequest.location,
          name: venueRequest.name,
          createdAt: Date.now(),
          sourceRequestId: venueRequest.id,
        };
        state.venues.push(venue);
      }
      venueRequest.status = status;
      venueRequest.adminNote = adminNote;
      venueRequest.reviewerId = user.id;
      venueRequest.venueId = venue?.id || null;
      venueRequest.updatedAt = Date.now();
      const reviewed = reply(200, { venueRequest, venue: venue || null });
      reviewed.changed = true;
      return reviewed;
    });
  }

  if (pathname === '/api/admin/affiliation-codes' && request.method === 'POST') {
    if (user?.role !== 'admin' || user.isSubadmin) return reply(statusForUser(user), { error: '管理者専用です' });
    const body = await requestBody(request);
    const code = String(body?.code || '').trim().normalize('NFKC').toUpperCase().slice(0, 20);
    const name = String(body?.name || '').trim().slice(0, 100);
    if (!/^[A-Z0-9][A-Z0-9-]{0,19}$/.test(code) || !name) {
      return reply(400, { error: '英数字とハイフンの所属コード、所属名を入力してください' });
    }
    return transact(env, (state) => {
      state.affiliationCodes ||= [];
      if (state.affiliationCodes.some((item) => item.code === code)) return reply(409, { error: 'この所属コードは登録済みです' });
      const affiliationCode = { id: crypto.randomUUID(), code, name, createdAt: Date.now() };
      state.affiliationCodes.push(affiliationCode);
      const created = reply(201, { affiliationCode });
      created.changed = true;
      return created;
    });
  }

  const affiliationCodeMatch = pathname.match(/^\/api\/admin\/affiliation-codes\/([0-9a-f-]{36})$/i);
  if (affiliationCodeMatch && ['PATCH', 'DELETE'].includes(request.method)) {
    if (user?.role !== 'admin' || user.isSubadmin) return reply(statusForUser(user), { error: '管理者専用です' });
    if (request.method === 'DELETE') {
      return transact(env, (state) => {
        const code = (state.affiliationCodes || []).find((item) => item.id === affiliationCodeMatch[1]);
        if (!code) return reply(404, { error: '所属コードが見つかりません' });
        if ((state.teams || []).some((team) => team.affiliationCodeId === code.id)) {
          return reply(409, { error: 'チームで使用中の所属コードは削除できません' });
        }
        state.affiliationCodes = state.affiliationCodes.filter((item) => item.id !== code.id);
        const deleted = reply(200, { ok: true });
        deleted.changed = true;
        return deleted;
      });
    }
    const body = await requestBody(request);
    const code = String(body?.code || '').trim().normalize('NFKC').toUpperCase().slice(0, 20);
    const name = String(body?.name || '').trim().slice(0, 100);
    if (!/^[A-Z0-9][A-Z0-9-]{0,19}$/.test(code) || !name) {
      return reply(400, { error: '英数字とハイフンの所属コード、所属名を入力してください' });
    }
    return transact(env, (state) => {
      const affiliationCode = (state.affiliationCodes || []).find((item) => item.id === affiliationCodeMatch[1]);
      if (!affiliationCode) return reply(404, { error: '所属コードが見つかりません' });
      if (state.affiliationCodes.some((item) => item.id !== affiliationCode.id && item.code === code)) {
        return reply(409, { error: 'この所属コードは登録済みです' });
      }
      affiliationCode.code = code;
      affiliationCode.name = name;
      (state.teams || []).filter((team) => team.affiliationCodeId === affiliationCode.id).forEach((team) => {
        team.affiliationCode = code;
        team.affiliation = name;
      });
      const updated = reply(200, { affiliationCode });
      updated.changed = true;
      return updated;
    });
  }

  if (pathname === '/api/admin/official-meet-policy' && request.method === 'PATCH') {
    if (user?.role !== 'admin' || user.isSubadmin) return reply(statusForUser(user), { error: '管理者専用です' });
    const body = await requestBody(request);
    const criteria = typeof body?.criteria === 'string' ? body.criteria.trim().slice(0, 5000) : '';
    if (criteria.length < 20) return reply(400, { error: '公式大会の基準を20文字以上入力してください' });
    return transact(env, (state) => {
      state.officialMeetPolicy = criteria;
      const updated = reply(200, { criteria });
      updated.changed = true;
      return updated;
    });
  }

  const raceApplicationMatch = pathname.match(/^\/api\/admin\/race-applications\/([0-9a-f-]{36})$/i);
  if (raceApplicationMatch && request.method === 'PATCH') {
    if (user?.role !== 'admin' || user.isSubadmin) return reply(statusForUser(user), { error: '管理者専用です' });
    const body = await requestBody(request);
    const status = body?.status;
    const adminNote = typeof body?.adminNote === 'string' ? body.adminNote.trim().slice(0, 1000) : '';
    if (!['approved', 'rejected'].includes(status)) return reply(400, { error: '審査結果を選択してください' });
    if (status === 'rejected' && !adminNote) return reply(400, { error: '却下理由を入力してください' });
    return transact(env, (state) => {
      state.raceApplications ||= [];
      const application = state.raceApplications.find((item) => item.id === raceApplicationMatch[1]);
      if (!application) return reply(404, { error: '大会申請が見つかりません' });
      if (application.status !== 'pending') return reply(409, { error: 'この申請は審査済みです' });
      const organizer = state.accounts.users.find((item) => item.id === application.organizerId && item.role === 'organizer');
      if (!organizer) return reply(409, { error: '申請した運営者アカウントが見つかりません' });
      let race = null;
      if (status === 'approved') {
        race = {
          id: randomRaceId(),
          type: 'official',
          ownerId: application.organizerId,
          collaborationGroup: null,
          title: application.title,
          date: application.date,
          venue: application.venue,
          createdAt: Date.now(),
          events: [],
        };
        state.races[race.id] = race;
        application.raceId = race.id;
      }
      application.status = status;
      application.adminNote = adminNote;
      application.reviewerId = user.id;
      application.updatedAt = Date.now();
      const reviewed = reply(200, { application, race });
      reviewed.changed = true;
      return reviewed;
    });
  }

  if (pathname === '/api/admin/announcements' && request.method === 'POST') {
    if (user?.role !== 'admin') return reply(statusForUser(user), { error: '管理者専用です' });
    const body = await requestBody(request);
    const title = String(body.title || '').trim().slice(0, 120);
    const message = String(body.message || '').trim().slice(0, 3000);
    if (!title || !message) return reply(400, { error: '件名とお知らせ内容を入力してください' });
    return transact(env, (state) => {
      state.announcements ||= [];
      const announcement = {
        id: crypto.randomUUID(),
        title,
        message,
        important: body.important === true,
        authorId: user.id,
        createdAt: Date.now(),
        seenBy: [],
        hiddenBy: [],
      };
      state.announcements.push(announcement);
      const created = reply(201, { announcement, recipientCount: state.accounts.users.filter((item) => item.role === 'organizer').length });
      created.changed = true;
      return created;
    });
  }

  const supportStatusMatch = pathname.match(/^\/api\/admin\/support\/([0-9a-f-]{36})$/i);
  if (supportStatusMatch && request.method === 'PATCH') {
    if (user?.role !== 'admin') return reply(statusForUser(user), { error: '管理者専用です' });
    const body = await requestBody(request);
    if (!['open', 'answered', 'closed'].includes(body.status)) {
      return reply(400, { error: '対応状況の値が正しくありません' });
    }
    return transact(env, (state) => {
      const ticket = (state.supportTickets || []).find((item) => item.id === supportStatusMatch[1]);
      if (!ticket) return reply(404, { error: 'お問い合わせが見つかりません' });
      ticket.status = body.status;
      ticket.updatedAt = Date.now();
      const updated = reply(200, { ticket });
      updated.changed = true;
      return updated;
    });
  }

  const resetPasswordMatch = pathname.match(/^\/api\/admin\/organizers\/([0-9a-f-]{36})\/reset-password$/i);
  if (resetPasswordMatch && request.method === 'POST') {
    if (user?.role !== 'admin') return reply(statusForUser(user), { error: '管理者専用です' });
    const temporaryPassword = randomHex(12);
    const salt = randomHex(16);
    const passwordHash = await hashPassword(temporaryPassword, salt);
    return transact(env, (state) => {
      const organizer = state.accounts.users.find((item) => item.id === resetPasswordMatch[1] && item.role === 'organizer');
      if (!organizer) return reply(404, { error: '運営者アカウントが見つかりません' });
      organizer.salt = salt;
      organizer.passwordHash = passwordHash;
      organizer.hashIterations = PASSWORD_ITERATIONS;
      organizer.mustChangePassword = true;
      for (const [sessionId, session] of Object.entries(state.accounts.sessions)) {
        if (session.userId === organizer.id) delete state.accounts.sessions[sessionId];
      }
      const reset = reply(200, { temporaryPassword });
      reset.changed = true;
      return reset;
    });
  }

  if (pathname.startsWith('/api/admin/') && request.method === 'DELETE') {
    if (user?.role !== 'admin') return reply(statusForUser(user), { error: '管理者専用です' });
    const venueMatch = pathname.match(/^\/api\/admin\/venues\/([0-9a-f-]{36})$/i);
    if (venueMatch) {
      return transact(env, (state) => {
        state.venues ||= [];
        const venueIndex = state.venues.findIndex((venue) => venue.id === venueMatch[1]);
        if (venueIndex < 0) return reply(404, { error: '会場が見つかりません' });
        state.venues.splice(venueIndex, 1);
        const deleted = reply(200, { ok: true });
        deleted.changed = true;
        return deleted;
      });
    }
    const raceMatch = pathname.match(/^\/api\/admin\/races\/([A-Za-z0-9_-]{12})$/);
    if (raceMatch) {
      return transact(env, (state) => {
        if (!state.races[raceMatch[1]]) return reply(404, { error: '大会が見つかりません' });
        delete state.races[raceMatch[1]];
        const deleted = reply(200, { ok: true });
        deleted.changed = true;
        return deleted;
      });
    }
    const adminTeamMemberMatch = pathname.match(/^\/api\/admin\/teams\/([0-9a-f-]{36})\/members\/([0-9a-f-]{36})$/i);
    if (adminTeamMemberMatch) {
      const deleted = await transact(env, (state) => {
        const team = (state.teams || []).find((item) => item.id === adminTeamMemberMatch[1]);
        const member = team?.members?.find((item) => item.id === adminTeamMemberMatch[2]);
        if (!team || !member) return reply(404, { error: '所属メンバーが見つかりません' });
        team.members = team.members.filter((item) => item.id !== member.id);
        team.updatedAt = Date.now();
        recordTeamAudit(state, {
          action: 'member_deleted',
          teamId: team.id,
          teamName: team.name,
          memberName: member.name,
        }, user);
        const response = reply(200, { ok: true });
        response.changed = true;
        response.photoKeysToDelete = member.photoKey ? [member.photoKey] : [];
        return response;
      });
      deleted.body.warning = await removeTeamPhotos(env, deleted.photoKeysToDelete || []);
      return deleted;
    }
    const adminTeamMatch = pathname.match(/^\/api\/admin\/teams\/([0-9a-f-]{36})$/i);
    if (adminTeamMatch) {
      const deleted = await transact(env, (state) => {
        const index = (state.teams || []).findIndex((item) => item.id === adminTeamMatch[1]);
        if (index < 0) return reply(404, { error: 'チームが見つかりません' });
        const team = state.teams[index];
        state.teams.splice(index, 1);
        recordTeamAudit(state, {
          action: 'team_deleted',
          teamId: team.id,
          teamName: team.name,
          memberCount: (team.members || []).length,
        }, user);
        const response = reply(200, { ok: true });
        response.changed = true;
        response.photoKeysToDelete = (team.members || []).map((member) => member.photoKey).filter(Boolean);
        return response;
      });
      deleted.body.warning = await removeTeamPhotos(env, deleted.photoKeysToDelete || []);
      return deleted;
    }
    const adminMatch = pathname.match(/^\/api\/admin\/admins\/([0-9a-f-]{36})$/i);
    if (adminMatch) {
      return transact(env, (state) => {
        const adminId = adminMatch[1];
        const admin = state.accounts.users.find((item) => item.id === adminId && item.role === 'admin');
        if (!admin) return reply(404, { error: '管理者アカウントが見つかりません' });
        if (admin.id === user.id) return reply(409, { error: 'ログイン中の管理者は削除できません' });
        if (admin.email === String(env.ADMIN_EMAIL || '').trim().toLowerCase()) {
          return reply(403, { error: '初期管理者は削除できません' });
        }
        if (state.accounts.users.filter((item) => item.role === 'admin').length <= 1) {
          return reply(409, { error: '最後の管理者は削除できません' });
        }
        state.accounts.users = state.accounts.users.filter((item) => item.id !== adminId);
        for (const [sessionId, session] of Object.entries(state.accounts.sessions)) {
          if (session.userId === adminId) delete state.accounts.sessions[sessionId];
        }
        const deleted = reply(200, { ok: true });
        deleted.changed = true;
        return deleted;
      });
    }
    const organizerMatch = pathname.match(/^\/api\/admin\/organizers\/([0-9a-f-]{36})$/i);
    if (organizerMatch) {
      return transact(env, (state) => {
        const organizerId = organizerMatch[1];
        const organizer = state.accounts.users.find((item) => item.id === organizerId && item.role === 'organizer');
        if (!organizer) return reply(404, { error: '運営者アカウントが見つかりません' });
        let deletedRaces = 0;
        for (const [raceId, race] of Object.entries(state.races)) {
          if (race.ownerId === organizerId) {
            delete state.races[raceId];
            deletedRaces += 1;
          } else if (race.collaborationGroup?.memberIds.includes(organizerId)) {
            race.collaborationGroup.memberIds = race.collaborationGroup.memberIds.filter((id) => id !== organizerId);
          }
        }
        state.accounts.users = state.accounts.users.filter((item) => item.id !== organizerId);
        for (const [id, session] of Object.entries(state.accounts.sessions)) {
          if (session.userId === organizerId) delete state.accounts.sessions[id];
        }
        const deleted = reply(200, { ok: true, deletedRaces });
        deleted.changed = true;
        return deleted;
      });
    }
    return reply(404, { error: '削除対象が見つかりません' });
  }

  if (pathname === '/api/races' && request.method === 'GET') {
    if (!['organizer', 'admin'].includes(user?.role)) return reply(statusForUser(user), { error: 'ログインしてください' });
    const { state } = await loadState(env);
    const races = Object.values(state.races).filter((race) => isFullAdmin(user) || canManageRace(user, race));
    return reply(200, races.map((race) => organizerRaceDetails(race, user, state.accounts)));
  }

  if (pathname === '/api/races' && request.method === 'POST') {
    const body = await requestBody(request);
    if (user?.role !== 'organizer') return reply(statusForUser(user), { error: '大会作成には運営者ログインが必要です' });
    const title = String(body.title || '').trim().slice(0, 80);
    const type = body.type === 'practice' ? 'practice' : 'local';
    if (!title) return reply(400, { error: '大会名を入力してください' });
    return transact(env, (state) => {
      const race = {
        id: randomRaceId(),
        type,
        ownerId: user.id,
        collaborationGroup: null,
        title,
        date: String(body.date || '').slice(0, 10),
        venue: String(body.venue || '').trim().slice(0, 80),
        createdAt: Date.now(),
        events: [],
      };
      state.races[race.id] = race;
      const created = reply(201, race);
      created.changed = true;
      return created;
    });
  }

  const racePath = pathname.match(/^\/api\/races\/([A-Za-z0-9_-]{12})(?:\/(.*))?$/);
  if (!racePath) return reply(404, { error: 'ページが見つかりません' });
  const raceId = racePath[1];
  const actionParts = (racePath[2] || '').split('/');
  const action = actionParts[0] || '';
  const subaction = actionParts[1] || '';
  const memberId = actionParts[2] || '';
  const { state } = await loadState(env);
  const race = state.races[raceId];
  if (!race) return reply(404, { error: '大会が見つかりません' });

  if (action === 'snapshot' && request.method === 'GET') {
    const canManage = (!maintenanceStatus(state).enabled || isFullAdmin(user)) && canManageRace(user, race);
    return reply(200, {
      race: publicRace(race),
      access: {
        canManage,
        isOwner: ownsRace(user, race),
        isCollaborator: collaboratesOnRace(user, race),
        isAdmin: isFullAdmin(user),
        canManageGroup: isFullAdmin(user) || ownsRace(user, race),
      },
      group: canManage ? groupDetails(race, state.accounts) : null,
    });
  }

  if (action === 'access' && request.method === 'GET') {
    if (!['organizer', 'admin'].includes(user?.role)) return reply(statusForUser(user), { error: 'ログインしてください' });
    return reply(200, {
      canManage: canManageRace(user, race),
      isOwner: ownsRace(user, race),
      isCollaborator: collaboratesOnRace(user, race),
      isAdmin: isFullAdmin(user),
      canManageGroup: isFullAdmin(user) || ownsRace(user, race),
    });
  }

  if (action === 'group') {
    if (request.method === 'GET') {
      if (!canManageRace(user, race)) return reply(statusForUser(user), { error: 'この大会グループを表示する権限がありません' });
      return reply(200, { group: groupDetails(race, state.accounts) });
    }
    if (!canManageGroup(user, race)) return reply(statusForUser(user), { error: '共同運営グループを管理できるのは大会主催者または管理者だけです' });
    if (request.method === 'POST' && !subaction) {
      return transact(env, (latest) => {
        const latestRace = latest.races[raceId];
        if (!latestRace || !canManageGroup(user, latestRace)) return reply(403, { error: 'この大会グループを変更する権限がありません' });
        if (latestRace.collaborationGroup) return reply(409, { error: '共同運営グループは作成済みです' });
        latestRace.collaborationGroup = { createdAt: Date.now(), memberIds: [] };
        const created = reply(201, { group: groupDetails(latestRace, latest.accounts) });
        created.changed = true;
        return created;
      });
    }
    if (subaction === 'members' && request.method === 'POST') {
      const body = await requestBody(request);
      const email = String(body.email || '').trim().toLowerCase();
      return transact(env, (latest) => {
        const latestRace = latest.races[raceId];
        if (!latestRace || !canManageGroup(user, latestRace)) return reply(403, { error: 'この大会グループを変更する権限がありません' });
        if (!latestRace.collaborationGroup) return reply(409, { error: '先に共同運営グループを作成してください' });
        const invited = latest.accounts.users.find((item) => item.email === email && item.role === 'organizer');
        if (!invited) return reply(404, { error: 'このメールアドレスの運営者アカウントが見つかりません' });
        if (invited.id === latestRace.ownerId || latestRace.collaborationGroup.memberIds.includes(invited.id)) {
          return reply(409, { error: 'この運営者はすでにグループに参加しています' });
        }
        latestRace.collaborationGroup.memberIds.push(invited.id);
        const updated = reply(201, { group: groupDetails(latestRace, latest.accounts) });
        updated.changed = true;
        return updated;
      });
    }
    if (subaction === 'members' && memberId && request.method === 'DELETE') {
      return transact(env, (latest) => {
        const latestRace = latest.races[raceId];
        if (!latestRace || !canManageGroup(user, latestRace)) return reply(403, { error: 'この大会グループを変更する権限がありません' });
        if (!latestRace.collaborationGroup?.memberIds.includes(memberId)) {
          return reply(404, { error: '共同運営者が見つかりません' });
        }
        latestRace.collaborationGroup.memberIds = latestRace.collaborationGroup.memberIds.filter((id) => id !== memberId);
        const updated = reply(200, { group: groupDetails(latestRace, latest.accounts) });
        updated.changed = true;
        return updated;
      });
    }
    return reply(405, { error: 'このグループ操作には対応していません' });
  }

  if (['events', 'start', 'finish'].includes(action) && !canManageRace(user, race)) {
    return reply(statusForUser(user), { error: 'この大会を操作する権限がありません' });
  }
  if (request.method === 'GET' && !action) return reply(200, publicRace(race));

  if (action === 'events' && request.method === 'PATCH') {
    const body = await requestBody(request);
    if (subaction === 'order') {
      const eventIds = Array.isArray(body.eventIds) ? body.eventIds : [];
      return transact(env, (latest) => {
        const latestRace = latest.races[raceId];
        if (!latestRace || !canManageRace(user, latestRace)) {
          return reply(403, { error: 'この大会を操作する権限がありません' });
        }
        const currentIds = latestRace.events.map((item) => item.id);
        if (eventIds.length !== currentIds.length
          || new Set(eventIds).size !== currentIds.length
          || eventIds.some((id) => !currentIds.includes(id))) {
          return reply(400, { error: '競技順のデータが正しくありません' });
        }
        const before = latestRace.events.map(({ id, name, round }) => ({ id, name, round }));
        const eventsById = new Map(latestRace.events.map((item) => [item.id, item]));
        latestRace.events = eventIds.map((id) => eventsById.get(id));
        const after = latestRace.events.map(({ id, name, round }) => ({ id, name, round }));
        addAuditEntry(latest, user, latestRace, 'event_order_changed', before, after);
        const updated = reply(200, { race: latestRace });
        updated.changed = true;
        return updated;
      });
    }

    const latestEvent = race.events.find((item) => item.id === subaction);
    if (!latestEvent) return reply(404, { error: '競技が見つかりません' });
    const originalEventSnapshot = JSON.stringify(latestEvent);
    const name = String(body.name || '').trim().slice(0, 60);
    const round = String(body.round || '').trim().slice(0, 30);
    const athletes = Array.isArray(body.athletes) ? body.athletes : [];
    const discipline = body.discipline || latestEvent.discipline || 'track';
    const stages = body.stages === undefined ? latestEvent.stages || [] : normalizedStages(body.stages);
    const fieldKind = String(body.fieldKind || latestEvent.fieldKind || '');
    const startedAt = body.startedAt === null || body.startedAt === '' ? null : Number(body.startedAt);
    const scheduledAt = body.scheduledAt === null || body.scheduledAt === '' ? null : Number(body.scheduledAt);
    if (!EVENT_DISCIPLINES.has(discipline)
      || (['relay', 'ekiden', 'road'].includes(discipline) && stages.length === 0)
      || (['jump', 'throw'].includes(discipline) && !FIELD_EVENT_KINDS.has(fieldKind))
      || !name || !athletes.length || athletes.length > 12
      || (startedAt !== null && (!Number.isFinite(startedAt) || startedAt < 0))
      || (scheduledAt !== null && (!Number.isFinite(scheduledAt) || scheduledAt < 0))) {
      return reply(400, { error: '競技名、選手、開始予定・記録時刻を確認してください' });
    }
    const currentAthleteIds = new Set(latestEvent.athletes.map((item) => item.id));
    const receivedIds = athletes.map((item) => String(item.id || '')).filter(Boolean);
    if (new Set(receivedIds).size !== receivedIds.length || receivedIds.some((id) => !currentAthleteIds.has(id))) {
      return reply(400, { error: '選手データが正しくありません。画面を再読み込みしてください' });
    }
    const updatedAthletes = athletes.map((athlete, index) => {
      const athleteName = String(athlete.name || '').trim().slice(0, 50);
      const current = athlete.id ? latestEvent.athletes.find((item) => item.id === athlete.id) : null;
      const finishedAt = athlete.finishedAt === null || athlete.finishedAt === '' ? null : Number(athlete.finishedAt);
      return {
        id: current?.id || crypto.randomUUID(),
        lane: index + 1,
        name: athleteName,
        team: String(athlete.team || '').trim().slice(0, 50),
        grade: String(athlete.grade || '').trim().slice(0, 30),
        finishedAt,
        attempts: Array.isArray(athlete.attempts) ? athlete.attempts.map((attempt) => ({
          status: attempt?.status,
          value: attempt?.status === 'valid' ? attempt.value : null,
          height: Number.isFinite(attempt?.height) ? attempt.height : null,
        })) : current?.attempts || [],
        splits: Array.isArray(athlete.splits) ? athlete.splits.map(Number) : current?.splits || [],
        runners: Array.isArray(athlete.runners) ? parseTeamList(athlete.runners, 20, 80) : current?.runners || [],
      };
    });
    if (updatedAthletes.some((item) => !item.name
      || (item.finishedAt !== null && (!Number.isFinite(item.finishedAt) || item.finishedAt < 0
        || startedAt === null || item.finishedAt <= startedAt))
      || (['jump', 'throw'].includes(discipline) && !validFieldAttempts(item.attempts, fieldKind))
      || (['relay', 'ekiden'].includes(discipline) && item.runners.length !== stages.length)
      || (['relay', 'ekiden', 'road'].includes(discipline) && !validSplits(item.splits, stages.length)))) {
      return reply(400, { error: '選手名と、スタート後の正しいフィニッシュ時刻を入力してください' });
    }
    return transact(env, (latest) => {
      const latestRace = latest.races[raceId];
      const event = latestRace?.events.find((item) => item.id === subaction);
      if (!latestRace) return reply(404, { error: '大会が見つかりません' });
      if (!event) return reply(404, { error: '競技が見つかりません' });
      if (!canManageRace(user, latestRace)) {
        return reply(403, { error: 'この大会を操作する権限がありません' });
      }
      if (JSON.stringify(event) !== originalEventSnapshot) {
        return reply(409, { error: '競技情報が同時に更新されました。画面を再読み込みしてください' });
      }
      const before = structuredClone(event);
      event.name = name;
      event.round = round;
      event.discipline = discipline;
      event.stages = stages;
      event.fieldKind = fieldKind;
      event.startedAt = startedAt;
      event.scheduledAt = scheduledAt;
      event.athletes = updatedAthletes;
      event.status = startedAt === null ? 'ready'
        : updatedAthletes.every((item) => item.finishedAt !== null) ? 'complete'
          : 'running';
      addAuditEntry(latest, user, latestRace, 'event_updated', before, event);
      const updated = reply(200, { race: latestRace, event });
      updated.changed = true;
      return updated;
    });
  }

  if (request.method === 'POST' && action === 'events') {
    const body = await requestBody(request);
    const name = String(body.name || '').trim().slice(0, 60);
    const round = String(body.round || '').trim().slice(0, 30);
    const discipline = body.discipline || 'track';
    const stages = normalizedStages(body.stages);
    const fieldKind = String(body.fieldKind || '');
    const athletes = Array.isArray(body.athletes) ? body.athletes.slice(0, 12) : [];
    const scheduledAt = body.scheduledAt === null || body.scheduledAt === '' || body.scheduledAt === undefined
      ? null
      : Number(body.scheduledAt);
    if (!EVENT_DISCIPLINES.has(discipline)
      || (['relay', 'ekiden', 'road'].includes(discipline) && stages.length === 0)
      || (['jump', 'throw'].includes(discipline) && !FIELD_EVENT_KINDS.has(fieldKind))
      || !name || athletes.length === 0
      || (scheduledAt !== null && (!Number.isFinite(scheduledAt) || scheduledAt < 0))) {
      return reply(400, { error: '競技名、選手、開始予定時刻を確認してください' });
    }
    const event = {
      id: crypto.randomUUID(),
      name,
      round,
      scheduledAt,
      status: 'ready',
      startedAt: null,
      athletes: athletes.map((athlete, index) => ({
        id: crypto.randomUUID(),
        lane: index + 1,
        name: String(athlete.name || '').trim().slice(0, 50),
        team: String(athlete.team || '').trim().slice(0, 50),
        grade: String(athlete.grade || '').trim().slice(0, 30),
        finishedAt: null,
        attempts: Array.isArray(athlete.attempts) ? athlete.attempts.map((attempt) => ({
          status: attempt?.status,
          value: attempt?.status === 'valid' ? attempt.value : null,
          height: Number.isFinite(attempt?.height) ? attempt.height : null,
        })) : [],
        splits: Array.isArray(athlete.splits) ? athlete.splits.map(Number) : [],
        runners: Array.isArray(athlete.runners) ? parseTeamList(athlete.runners, 20, 80) : [],
      })).filter((athlete) => athlete.name),
    };
    event.discipline = discipline;
    event.stages = stages;
    event.fieldKind = fieldKind;
    if (event.athletes.length === 0) return reply(400, { error: '選手名を入力してください' });
    if (event.athletes.some((athlete) => (['jump', 'throw'].includes(discipline) && !validFieldAttempts(athlete.attempts, fieldKind))
      || (['relay', 'ekiden'].includes(discipline) && athlete.runners.length !== stages.length)
      || (['relay', 'ekiden', 'road'].includes(discipline) && !validSplits(athlete.splits, stages.length)))) {
      return reply(400, { error: '試技、走者、区間通過時刻の内容を確認してください' });
    }
    return transact(env, (latest) => {
      const latestRace = latest.races[raceId];
      if (!latestRace) return reply(404, { error: '大会が見つかりません' });
      if (!canManageRace(user, latestRace)) return reply(403, { error: 'この大会を操作する権限がありません' });
      latestRace.events.push(event);
      const created = reply(201, { race: latestRace, event });
      created.changed = true;
      return created;
    });
  }

  if (request.method === 'POST' && (action === 'start' || action === 'finish')) {
    const body = await requestBody(request);
    const clientTime = Number(body.clientTime);
    if (!Number.isFinite(clientTime) || clientTime < 0) return reply(400, { error: '時刻を取得できませんでした' });
    return transact(env, (latest) => {
      const latestRace = latest.races[raceId];
      if (!latestRace) return reply(404, { error: '大会が見つかりません' });
      if (!canManageRace(user, latestRace)) return reply(403, { error: 'この大会を操作する権限がありません' });
      const event = latestRace.events.find((item) => item.id === body.eventId);
      if (!event) return reply(404, { error: '競技が見つかりません' });
      if (['jump', 'throw'].includes(event.discipline)) return reply(400, { error: '跳躍・投擲は試技記録を編集してください' });
      if (action === 'start') {
        if (event.startedAt) return reply(409, { error: 'この組はすでにスタートしています' });
        event.startedAt = clientTime;
        event.status = 'running';
      } else {
        const athlete = event.athletes.find((item) => item.id === body.athleteId);
        if (!athlete) return reply(404, { error: '選手が見つかりません' });
        if (!event.startedAt) return reply(409, { error: '先にスタートを記録してください' });
        if (athlete.finishedAt) return reply(409, { error: 'この選手の記録は登録済みです' });
        if (clientTime <= event.startedAt) return reply(400, { error: 'フィニッシュ時刻がスタート時刻より前です' });
        athlete.finishedAt = clientTime;
        if (event.athletes.every((item) => item.finishedAt)) event.status = 'complete';
      }
      const updated = reply(200, { race: latestRace });
      updated.changed = true;
      return updated;
    });
  }

  return reply(405, { error: 'この操作には対応していません' });
}

async function serveAsset(request, env, pathname) {
  if (pathname === '/' || pathname === '/admin' || pathname === '/login' || /^\/r\/[A-Za-z0-9_-]{12}$/.test(pathname)) {
    const indexUrl = new URL(request.url);
    indexUrl.pathname = '/';
    return env.ASSETS.fetch(new Request(indexUrl, request));
  }
  return env.ASSETS.fetch(request);
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      const functionPrefix = '/functions/v1/api';
      if (url.pathname.startsWith(functionPrefix)) {
        url.pathname = url.pathname.slice(functionPrefix.length) || '/';
      }
      if (url.pathname === '/healthz' && request.method === 'GET') {
        await loadState(env);
        return new Response('ok', { headers: { 'cache-control': 'no-store' } });
      }
      if (url.pathname.startsWith('/api/')) {
        await ensureAdmin(env);
        const token = cookieMap(request).sokuho_session;
        const tokenHash = token ? await digest(token) : null;
        const { state } = await loadState(env);
        const user = currentUser(state, tokenHash);
        return jsonResponse(await routeApi(request, env, url, user, tokenHash, state));
      }
      return serveAsset(request, env, url.pathname);
    } catch (error) {
      console.error(error);
      const status = error instanceof HttpError ? error.status : 500;
      const message = error instanceof HttpError ? error.message : 'サーバーエラーが発生しました';
      return jsonResponse(reply(status, { error: message }));
    }
  },
};
