import assert from 'node:assert/strict';
import test from 'node:test';

test('a changed deployment secret resets the existing admin password', async () => {
  const { default: initialBackend } = await import('./backend.mjs?admin-password-initial');
  const { default: updatedBackend } = await import('./backend.mjs?admin-password-updated');
  let version = 0;
  let state = { races: {}, accounts: { users: [], sessions: {} } };
  const DB = {
    async load() {
      return { version, state: structuredClone(state) };
    },
    async compareAndSwap(expectedVersion, nextState) {
      if (expectedVersion !== version) return false;
      state = structuredClone(nextState);
      version += 1;
      return true;
    },
  };
  const makeEnv = (password) => ({ DB, ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: password });
  const request = (backend, env, path, body) => backend.fetch(new Request(`https://example.test${path}`, {
    method: body ? 'POST' : 'GET',
    headers: body ? { 'content-type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined,
  }), env);

  const firstLoginPage = await request(initialBackend, makeEnv('initial-password-123'), '/api/auth/me');
  assert.equal(firstLoginPage.status, 200);
  const firstLogin = await request(initialBackend, makeEnv('initial-password-123'), '/api/auth/login', {
    email: 'admin@example.com',
    password: 'initial-password-123',
  });
  assert.equal(firstLogin.status, 200);
  assert.equal(Object.keys(state.accounts.sessions).length, 1);

  const updatedLoginPage = await request(updatedBackend, makeEnv('replacement-password-456'), '/api/auth/me');
  assert.equal(updatedLoginPage.status, 200);
  assert.equal(Object.keys(state.accounts.sessions).length, 0);

  const oldPasswordLogin = await request(updatedBackend, makeEnv('replacement-password-456'), '/api/auth/login', {
    email: 'admin@example.com',
    password: 'initial-password-123',
  });
  assert.equal(oldPasswordLogin.status, 401);

  const newPasswordLogin = await request(updatedBackend, makeEnv('replacement-password-456'), '/api/auth/login', {
    email: 'admin@example.com',
    password: 'replacement-password-456',
  });
  assert.equal(newPasswordLogin.status, 200);
});

test('login rejects credentials that do not match the selected account type', async () => {
  const { default: backend } = await import('./backend.mjs?auth-role-mismatch');
  let version = 0;
  let state = { races: {}, accounts: { users: [], sessions: {} } };
  const DB = {
    async load() {
      return { version, state: structuredClone(state) };
    },
    async compareAndSwap(expectedVersion, nextState) {
      if (expectedVersion !== version) return false;
      state = structuredClone(nextState);
      version += 1;
      return true;
    },
  };
  const env = { DB, ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'admin-password-123' };
  const request = (path, body) => backend.fetch(new Request(`https://example.test${path}`, {
    method: body ? 'POST' : 'GET',
    headers: body ? { 'content-type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined,
  }), env);

  await request('/api/auth/me');
  const registration = await request('/api/auth/register', {
    name: '運営者',
    email: 'organizer@example.com',
    password: 'organizer-password-123',
  });
  assert.equal(registration.status, 201);
  const initialSessionCount = Object.keys(state.accounts.sessions).length;

  const adminFromOrganizerLogin = await request('/api/auth/login', {
    email: env.ADMIN_EMAIL,
    password: env.ADMIN_PASSWORD,
    expectedRole: 'organizer',
  });
  assert.equal(adminFromOrganizerLogin.status, 403);
  assert.match((await adminFromOrganizerLogin.json()).error, /運営者アカウントではありません/);

  const organizerFromAdminLogin = await request('/api/auth/login', {
    email: 'organizer@example.com',
    password: 'organizer-password-123',
    expectedRole: 'admin',
  });
  assert.equal(organizerFromAdminLogin.status, 403);
  assert.match((await organizerFromAdminLogin.json()).error, /管理者アカウントではありません/);
  assert.equal(Object.keys(state.accounts.sessions).length, initialSessionCount);

  assert.equal((await request('/api/auth/login', {
    email: env.ADMIN_EMAIL,
    password: env.ADMIN_PASSWORD,
    expectedRole: 'unknown',
  })).status, 400);
});

test('organizers can request help and change a temporary password, while admins can reply and broadcast', async () => {
  const { default: backend } = await import('./backend.mjs?organizer-support');
  let version = 0;
  let state = { races: {}, accounts: { users: [], sessions: {} } };
  const DB = {
    async load() {
      return { version, state: structuredClone(state) };
    },
    async compareAndSwap(expectedVersion, nextState) {
      if (expectedVersion !== version) return false;
      state = structuredClone(nextState);
      version += 1;
      return true;
    },
  };
  const env = { DB, ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'admin-password-123' };
  const request = async (path, body, session, method = body ? 'POST' : 'GET') => backend.fetch(new Request(`https://example.test${path}`, {
    method,
    headers: {
      ...(body ? { 'content-type': 'application/json' } : {}),
      ...(session ? { 'x-sokuho-session': session } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  }), env);
  const json = async (response) => response.json();

  await request('/api/auth/me');
  const adminLogin = await request('/api/auth/login', {
    email: env.ADMIN_EMAIL,
    password: env.ADMIN_PASSWORD,
  });
  const adminSession = adminLogin.headers.get('x-sokuho-session');
  const registration = await request('/api/auth/register', {
    name: '運営者',
    email: 'organizer@example.com',
    password: 'organizer-password-123',
  });
  const organizer = await json(registration);
  const organizerId = organizer.user.id;
  const organizerSession = registration.headers.get('x-sokuho-session');

  const ticketResponse = await request('/api/support', {
    type: 'password',
    subject: 'パスワード変更依頼',
    message: 'パスワード変更をお願いします。',
  }, organizerSession);
  const ticket = (await json(ticketResponse)).ticket;
  assert.equal(ticketResponse.status, 201);
  assert.equal((await request('/api/admin/summary', undefined, organizerSession)).status, 403);

  const replyResponse = await request(`/api/support/${ticket.id}/messages`, {
    message: '本人確認後、一時パスワードを発行します。',
  }, adminSession);
  assert.equal(replyResponse.status, 200);
  assert.equal((await json(replyResponse)).ticket.status, 'answered');

  const resetResponse = await request(`/api/admin/organizers/${organizerId}/reset-password`, {}, adminSession);
  const { temporaryPassword } = await json(resetResponse);
  assert.equal(resetResponse.status, 200);
  assert.equal(temporaryPassword.length, 24);
  assert.equal((await json(await request('/api/auth/me', undefined, organizerSession))).user, null);
  assert.equal((await request('/api/auth/login', {
    email: 'organizer@example.com',
    password: 'organizer-password-123',
  })).status, 401);

  const temporaryLogin = await request('/api/auth/login', {
    email: 'organizer@example.com',
    password: temporaryPassword,
  });
  const temporarySession = temporaryLogin.headers.get('x-sokuho-session');
  assert.equal((await json(temporaryLogin)).user.mustChangePassword, true);
  assert.equal((await request('/api/races', undefined, temporarySession)).status, 403);

  const passwordChange = await request('/api/auth/password/change', {
    password: 'organizer-password-new-456',
  }, temporarySession);
  assert.equal(passwordChange.status, 200);
  assert.equal((await json(await request('/api/auth/me', undefined, temporarySession))).user.mustChangePassword, false);
  assert.equal((await request('/api/auth/login', {
    email: 'organizer@example.com',
    password: temporaryPassword,
  })).status, 401);
  assert.equal((await request('/api/auth/login', {
    email: 'organizer@example.com',
    password: 'organizer-password-new-456',
  })).status, 200);

  const raceResponse = await request('/api/races', {
    title: '公開テスト大会',
    date: '2026-11-13',
  }, temporarySession);
  const race = await json(raceResponse);
  assert.equal(raceResponse.status, 201);
  assert.equal(race.type, 'local');
  const publicSnapshot = await json(await request(`/api/races/${race.id}/snapshot`));
  assert.equal(publicSnapshot.race.id, race.id);
  assert.deepEqual(publicSnapshot.access, {
    canManage: false,
    isOwner: false,
    isCollaborator: false,
    isAdmin: false,
    canManageGroup: false,
  });
  assert.equal(publicSnapshot.group, null);
  const addEvent = await request(`/api/races/${race.id}/events`, {
    name: '男子100m',
    scheduledAt: 1763020000000,
    athletes: [{ name: 'テスト選手', team: '青葉中', grade: '中2' }],
  }, temporarySession);
  assert.equal(addEvent.status, 201);
  const firstEvent = (await json(addEvent)).event;
  assert.equal(firstEvent.athletes[0].grade, '中2');
  assert.equal(firstEvent.scheduledAt, 1763020000000);
  const adminRaces = await request('/api/races', undefined, adminSession);
  assert.equal(adminRaces.status, 200);
  assert.equal((await json(adminRaces)).some((item) => item.id === race.id), true);
  const adminSnapshot = await json(await request(`/api/races/${race.id}/snapshot`, undefined, adminSession));
  assert.deepEqual(adminSnapshot.access, {
    canManage: true,
    isOwner: false,
    isCollaborator: false,
    isAdmin: true,
    canManageGroup: true,
  });
  const adminEvent = await request(`/api/races/${race.id}/events`, {
    name: '管理者追加競技',
    athletes: [{ name: '管理者登録選手' }],
  }, adminSession);
  assert.equal(adminEvent.status, 201);
  const adminEventId = (await json(adminEvent)).event.id;
  assert.equal((await request(`/api/races/${race.id}/group`, {}, adminSession)).status, 201);
  assert.equal((await request(`/api/races/${race.id}/group/members`, {
    email: 'admin@example.com',
  }, adminSession)).status, 404);
  const secondOrganizer = await request('/api/auth/register', {
    name: '共同運営者',
    email: 'collaborator@example.com',
    password: 'collaborator-password-123',
  });
  assert.equal(secondOrganizer.status, 201);
  const invitedOrganizer = await request(`/api/races/${race.id}/group/members`, {
    email: 'collaborator@example.com',
  }, adminSession);
  assert.equal(invitedOrganizer.status, 201);
  assert.equal((await json(invitedOrganizer)).group.members[0].email, 'collaborator@example.com');
  assert.equal((await request(`/api/races/${race.id}/events/${firstEvent.id}`, {
    name: '記録を修正',
    round: '決勝',
    startedAt: null,
    scheduledAt: null,
    athletes: firstEvent.athletes.map((athlete) => ({ ...athlete, grade: '中3', finishedAt: null })),
  }, undefined, 'PATCH')).status, 401);
  const start = await request(`/api/races/${race.id}/start`, {
    eventId: firstEvent.id,
    clientTime: 1000,
  }, temporarySession);
  assert.equal(start.status, 200);
  const finish = await request(`/api/races/${race.id}/finish`, {
    eventId: firstEvent.id,
    athleteId: firstEvent.athletes[0].id,
    clientTime: 61000,
  }, temporarySession);
  assert.equal(finish.status, 200);
  const updateEvent = await request(`/api/races/${race.id}/events/${firstEvent.id}`, {
    name: '男子100m 決勝',
    round: '決勝',
    startedAt: 1000,
    scheduledAt: 1763020000000,
    athletes: [{ ...firstEvent.athletes[0], grade: '中3', finishedAt: 62000 }],
  }, temporarySession, 'PATCH');
  assert.equal(updateEvent.status, 200);
  const updatedEvent = (await json(updateEvent)).event;
  assert.equal(updatedEvent.athletes[0].finishedAt, 62000);
  assert.equal(updatedEvent.athletes[0].grade, '中3');
  const invalidCorrection = await request(`/api/races/${race.id}/events/${firstEvent.id}`, {
    name: '不正な記録',
    round: '決勝',
    startedAt: 1000,
    scheduledAt: null,
    athletes: [{ ...updatedEvent.athletes[0], finishedAt: 1000 }],
  }, temporarySession, 'PATCH');
  assert.equal(invalidCorrection.status, 400);
  assert.equal(state.races[race.id].events[0].athletes[0].finishedAt, 62000);
  const addSecondEvent = await request(`/api/races/${race.id}/events`, {
    name: '女子100m',
    athletes: [{ name: '別の選手', team: '港中', grade: '中1' }],
  }, temporarySession);
  const secondEvent = (await json(addSecondEvent)).event;
  const reordered = await request(`/api/races/${race.id}/events/order`, {
    eventIds: [secondEvent.id, firstEvent.id, adminEventId],
  }, temporarySession, 'PATCH');
  assert.equal(reordered.status, 200);
  assert.deepEqual((await json(reordered)).race.events.map((item) => item.id), [secondEvent.id, firstEvent.id, adminEventId]);
  assert.equal(state.auditLog.length, 2);
  const publicRaceAfterUpdate = await json(await request(`/api/races/${race.id}`));
  assert.equal(publicRaceAfterUpdate.id, race.id);
  assert.equal(publicRaceAfterUpdate.events[1].name, '男子100m 決勝');
  assert.equal(publicRaceAfterUpdate.events[1].athletes[0].grade, '中3');

  const announcement = await request('/api/admin/announcements', {
    title: 'アップデートのお知らせ',
    message: '新機能を追加しました。',
    important: true,
  }, adminSession);
  assert.equal(announcement.status, 201);
  const adminSummary = await json(await request('/api/admin/summary', undefined, adminSession));
  assert.equal(adminSummary.races[0].publicPath, `/r/${race.id}`);
  assert.equal(adminSummary.auditLog[0].action, 'event_order_changed');
  assert.equal(adminSummary.auditLog[0].actor.id, organizerId);
  assert.equal(adminSummary.auditLog[1].action, 'event_updated');
  const portal = await json(await request('/api/organizer/portal', undefined, temporarySession));
  assert.equal(portal.supportTickets.length, 1);
  assert.equal(portal.supportTickets[0].messages.at(-1).senderRole, 'admin');
  assert.equal(portal.announcements[0].seen, false);
  assert.equal(portal.announcements[0].important, true);
  assert.equal(portal.announcements[0].hidden, false);
  assert.equal(Object.hasOwn(portal.announcements[0], 'hiddenBy'), false);
  const readResponse = await request(`/api/organizer/announcements/${portal.announcements[0].id}/read`, {}, temporarySession);
  assert.equal(readResponse.status, 200);
  const hideResponse = await request(`/api/organizer/announcements/${portal.announcements[0].id}/hide`, {}, temporarySession);
  assert.equal(hideResponse.status, 200);
  const updatedPortal = await json(await request('/api/organizer/portal', undefined, temporarySession));
  assert.equal(updatedPortal.announcements[0].seen, true);
  assert.equal(updatedPortal.announcements[0].hidden, true);
  const restoreResponse = await request(`/api/organizer/announcements/${portal.announcements[0].id}/restore`, {}, temporarySession);
  assert.equal(restoreResponse.status, 200);
  assert.equal((await json(await request('/api/organizer/portal', undefined, temporarySession))).announcements[0].hidden, false);

  const closedTicket = await request(`/api/admin/support/${ticket.id}`, { status: 'closed' }, adminSession, 'PATCH');
  assert.equal(closedTicket.status, 200);
  assert.equal((await json(await request('/api/organizer/portal', undefined, temporarySession))).supportTickets[0].status, 'closed');

  const applicationDetails = {
    title: '公式申請テスト大会',
    date: '2027-05-01',
    venue: '中央競技場',
    reason: '地区連盟主催の公式競技会として開催するため申請します。',
    acceptedCriteria: true,
  };
  assert.equal((await request('/api/organizer/race-applications', applicationDetails, temporarySession)).status, 409);
  const criteria = '公認団体が主催し、競技規則と計時記録を確認できる大会を公式大会として審査します。';
  assert.equal((await request('/api/admin/official-meet-policy', { criteria }, adminSession, 'PATCH')).status, 200);
  assert.equal((await request('/api/organizer/race-applications', {
    ...applicationDetails,
    acceptedCriteria: false,
  }, temporarySession)).status, 400);
  const applicationResponse = await request('/api/organizer/race-applications', applicationDetails, temporarySession);
  const application = (await json(applicationResponse)).application;
  assert.equal(applicationResponse.status, 201);
  assert.equal(application.criteriaAtSubmission, criteria);
  const applicationSummary = await json(await request('/api/admin/summary', undefined, adminSession));
  assert.equal(applicationSummary.raceApplications[0].id, application.id);
  const approvalResponse = await request(`/api/admin/race-applications/${application.id}`, {
    status: 'approved',
  }, adminSession, 'PATCH');
  assert.equal(approvalResponse.status, 200);
  const approval = await json(approvalResponse);
  const approvedRace = state.races[approval.application.raceId];
  assert.equal(approvedRace.type, 'official');
  assert.equal(approvedRace.ownerId, organizerId);
  assert.equal((await request(`/api/admin/race-applications/${application.id}`, {
    status: 'approved',
  }, adminSession, 'PATCH')).status, 409);
  const practiceRaceResponse = await request('/api/races', {
    title: '校内トライアル',
    type: 'practice',
  }, temporarySession);
  assert.equal(practiceRaceResponse.status, 201);
  assert.equal((await json(practiceRaceResponse)).type, 'practice');

  const calendarItemResponse = await request('/api/calendar', {
    title: '地区記録会の準備',
    label: '大会準備',
    description: '会場担当者と打ち合わせ',
    startsAt: 1800000000000,
    endsAt: 1800003600000,
    color: '#347c73',
  }, temporarySession);
  const calendarItem = (await json(calendarItemResponse)).item;
  assert.equal(calendarItemResponse.status, 201);
  assert.equal(calendarItem.ownerId, organizerId);
  assert.equal((await json(await request('/api/calendar', undefined, secondOrganizer.headers.get('x-sokuho-session')))).length, 0);
  const adminCalendar = await json(await request('/api/calendar', undefined, adminSession));
  assert.equal(adminCalendar[0].owner.email, 'organizer@example.com');
  assert.equal((await request(`/api/calendar/${calendarItem.id}`, {
    title: '第三者の編集',
    label: '別件',
    description: '',
    startsAt: calendarItem.startsAt,
    endsAt: calendarItem.endsAt,
    color: '#347c73',
  }, secondOrganizer.headers.get('x-sokuho-session'), 'PATCH')).status, 403);
  assert.equal((await request(`/api/calendar/${calendarItem.id}`, {
    title: '管理者が更新',
    label: calendarItem.label,
    description: calendarItem.description,
    startsAt: calendarItem.startsAt,
    endsAt: calendarItem.endsAt,
    color: calendarItem.color,
  }, adminSession, 'PATCH')).status, 200);
  assert.equal((await request(`/api/calendar/${calendarItem.id}`, undefined, adminSession, 'DELETE')).status, 200);

  const fieldEventResponse = await request(`/api/races/${race.id}/events`, {
    name: '男子走幅跳',
    discipline: 'jump',
    fieldKind: 'long_jump',
    athletes: [{
      name: '跳躍選手',
      attempts: [
        { status: 'valid', value: 6.42 },
        { status: 'foul', value: null },
        { status: 'pass', value: null },
      ],
    }],
  }, temporarySession);
  const fieldEvent = (await json(fieldEventResponse)).event;
  assert.equal(fieldEventResponse.status, 201);
  assert.equal(fieldEvent.discipline, 'jump');
  assert.equal(fieldEvent.athletes[0].attempts[1].status, 'foul');
  const highJumpEvent = await request(`/api/races/${race.id}/events`, {
    name: '女子走高跳',
    discipline: 'jump',
    fieldKind: 'high_jump',
    athletes: [{ name: '跳躍選手', attempts: Array.from({ length: 8 }, () => ({ status: 'valid', value: 1.5, height: 1.5 })) }],
  }, temporarySession);
  assert.equal(highJumpEvent.status, 201);
  assert.equal((await request(`/api/races/${race.id}/start`, {
    eventId: fieldEvent.id,
    clientTime: 1000,
  }, temporarySession)).status, 400);
  assert.equal((await request(`/api/races/${race.id}/events`, {
    name: '試技超過',
    discipline: 'throw',
    fieldKind: 'javelin',
    athletes: [{ name: '投擲選手', attempts: Array.from({ length: 7 }, () => ({ status: 'valid', value: 50 })) }],
  }, temporarySession)).status, 400);

  const ekidenEventResponse = await request(`/api/races/${race.id}/events`, {
    name: '大学駅伝',
    discipline: 'ekiden',
    stages: ['1区 10km', '2区 8km'],
    athletes: [{ name: '青葉大学', runners: ['第1走者', '第2走者'], splits: [1800000, 3300000] }],
  }, temporarySession);
  const ekidenEvent = (await json(ekidenEventResponse)).event;
  assert.equal(ekidenEventResponse.status, 201);
  assert.deepEqual(ekidenEvent.stages, ['1区 10km', '2区 8km']);
  assert.deepEqual(ekidenEvent.athletes[0].splits, [1800000, 3300000]);
  assert.equal((await request(`/api/races/${race.id}/events`, {
    name: '区間数不一致',
    discipline: 'ekiden',
    stages: ['1区', '2区'],
    athletes: [{ name: '青葉大学', runners: ['第1走者'], splits: [] }],
  }, temporarySession)).status, 400);
});

test('admins can manage UN-member country venues and review organizer venue requests', async () => {
  const { default: backend } = await import('./backend.mjs?admin-venue-catalog');
  let version = 0;
  let state = { races: {}, accounts: { users: [], sessions: {} } };
  const DB = {
    async load() {
      return { version, state: structuredClone(state) };
    },
    async compareAndSwap(expectedVersion, nextState) {
      if (expectedVersion !== version) return false;
      state = structuredClone(nextState);
      version += 1;
      return true;
    },
  };
  const env = { DB, ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'admin-password-123' };
  const request = async (path, body, session, method = body ? 'POST' : 'GET') => backend.fetch(new Request(`https://example.test${path}`, {
    method,
    headers: {
      ...(body ? { 'content-type': 'application/json' } : {}),
      ...(session ? { 'x-sokuho-session': session } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  }), env);
  const json = async (response) => response.json();

  await request('/api/auth/me');
  const adminLogin = await request('/api/auth/login', {
    email: env.ADMIN_EMAIL,
    password: env.ADMIN_PASSWORD,
  });
  const adminSession = adminLogin.headers.get('x-sokuho-session');
  const registration = await request('/api/auth/register', {
    name: '運営者',
    email: 'venue-organizer@example.com',
    password: 'organizer-password-123',
  });
  const organizerSession = registration.headers.get('x-sokuho-session');

  assert.equal((await request('/api/admin/profile', { name: '管理者名' }, undefined, 'PATCH')).status, 401);
  assert.equal((await request('/api/admin/profile', { name: '管理者名' }, organizerSession, 'PATCH')).status, 403);
  assert.equal((await request('/api/admin/profile', { name: '   ' }, adminSession, 'PATCH')).status, 400);
  const profileResponse = await request('/api/admin/profile', { name: '大会管理者' }, adminSession, 'PATCH');
  assert.equal(profileResponse.status, 200);
  const updatedAdmin = (await json(profileResponse)).admin;
  assert.equal(updatedAdmin.name, '大会管理者');
  assert.equal(updatedAdmin.email, 'admin@example.com');

  assert.equal((await request('/api/admin/venues', { countryCode: 'JP', location: '東京都', name: '国立競技場' })).status, 401);
  assert.equal((await request('/api/admin/venues', { countryCode: 'JP', location: '東京都', name: '国立競技場' }, organizerSession)).status, 403);
  assert.equal((await request('/api/admin/venues', { countryCode: 'VA', location: '東京都', name: '国立競技場' }, adminSession)).status, 400);

  const domesticResponse = await request('/api/admin/venues', {
    countryCode: 'JP',
    location: '東京都',
    name: '国立競技場',
    address: '東京都新宿区霞ヶ丘町10-1',
  }, adminSession);
  const domesticVenue = (await json(domesticResponse)).venue;
  assert.equal(domesticResponse.status, 201);
  assert.equal(domesticVenue.countryCode, 'JP');
  assert.equal(domesticVenue.address, '東京都新宿区霞ヶ丘町10-1');
  assert.match(domesticVenue.sokuhoCode, /^\d+$/);
  state.venues.find((venue) => venue.id === domesticVenue.id).sokuhoCode = 'SOKUHO-OLD-CODE';
  const internationalResponse = await request('/api/admin/venues', {
    countryCode: 'US',
    location: 'アメリカ・カリフォルニア州',
    name: 'Example Stadium',
  }, adminSession);
  assert.equal(internationalResponse.status, 201);

  const portal = await json(await request('/api/organizer/portal', undefined, organizerSession));
  assert.equal(portal.countryCodes.length, 193);
  assert.deepEqual(portal.venues.map(({ countryCode, location, name }) => ({ countryCode, location, name })), [
    { countryCode: 'JP', location: '東京都', name: '国立競技場' },
    { countryCode: 'US', location: 'アメリカ・カリフォルニア州', name: 'Example Stadium' },
  ]);
  assert.equal(portal.venues[0].sokuhoCode, domesticVenue.sokuhoCode);
  assert.equal((await request(`/api/admin/venues/${domesticVenue.id}`, undefined, organizerSession, 'DELETE')).status, 403);
  assert.equal((await request(`/api/admin/venues/${domesticVenue.id}`, {
    countryCode: 'JP',
    location: '東京都新宿区',
    name: '国立競技場（編集）',
    address: '東京都新宿区霞ヶ丘町10-2',
  }, organizerSession, 'PATCH')).status, 403);
  const editResponse = await request(`/api/admin/venues/${domesticVenue.id}`, {
    countryCode: 'JP',
    location: '東京都新宿区',
    name: '国立競技場（編集）',
    address: '東京都新宿区霞ヶ丘町10-2',
  }, adminSession, 'PATCH');
  const editedVenue = (await json(editResponse)).venue;
  assert.equal(editResponse.status, 200);
  assert.equal(editedVenue.name, '国立競技場（編集）');
  assert.equal(editedVenue.address, '東京都新宿区霞ヶ丘町10-2');
  assert.equal(editedVenue.sokuhoCode, domesticVenue.sokuhoCode);
  assert.equal((await request(`/api/admin/venues/${domesticVenue.id}`, {
    countryCode: 'US',
    location: 'アメリカ・カリフォルニア州',
    name: 'Example Stadium',
    address: '',
  }, adminSession, 'PATCH')).status, 409);
  assert.equal((await request(`/api/admin/venues/${domesticVenue.id}`, undefined, adminSession, 'DELETE')).status, 200);
  const raceResponse = await request('/api/races', {
    title: '申請テスト大会',
    date: '2026-11-13',
  }, organizerSession);
  const race = await json(raceResponse);
  assert.equal(raceResponse.status, 201);

  const requestDetails = {
    raceId: race.id,
    countryCode: 'JP',
    location: '大阪府大阪市',
    name: '申請会場',
    website: 'https://example.jp/venue',
    reason: 'この大会の会場として利用予定のため登録を申請します。',
  };
  assert.equal((await request('/api/organizer/venue-requests', requestDetails)).status, 401);
  assert.equal((await request('/api/organizer/venue-requests', { ...requestDetails, website: 'http://example.jp' }, organizerSession)).status, 400);
  const venueRequestResponse = await request('/api/organizer/venue-requests', requestDetails, organizerSession);
  const venueRequest = (await json(venueRequestResponse)).venueRequest;
  assert.equal(venueRequestResponse.status, 201);
  assert.equal(venueRequest.raceId, race.id);
  assert.equal((await request('/api/organizer/venue-requests', requestDetails, organizerSession)).status, 409);

  const adminSummary = await json(await request('/api/admin/summary', undefined, adminSession));
  assert.equal(adminSummary.countryCodes.length, 193);
  assert.equal(adminSummary.venueRequests[0].organizer.email, 'venue-organizer@example.com');
  assert.equal(adminSummary.venueRequests[0].raceTitle, '申請テスト大会');
  assert.equal((await request(`/api/admin/venue-requests/${venueRequest.id}`, { status: 'approved' }, organizerSession, 'PATCH')).status, 403);
  assert.equal((await request(`/api/admin/venue-requests/${venueRequest.id}`, { status: 'approved' }, adminSession, 'PATCH')).status, 200);
  assert.equal((await request(`/api/admin/venue-requests/${venueRequest.id}`, { status: 'approved' }, adminSession, 'PATCH')).status, 409);

  const organizerPortal = await json(await request('/api/organizer/portal', undefined, organizerSession));
  assert.equal(organizerPortal.venueRequests[0].status, 'approved');
  const summary = await json(await request('/api/admin/summary', undefined, adminSession));
  assert.equal(summary.admin.name, '大会管理者');
  assert.deepEqual(summary.venues.map((venue) => venue.name), ['Example Stadium', '申請会場']);

  const rejectedRequestResponse = await request('/api/organizer/venue-requests', {
    ...requestDetails,
    location: '北海道札幌市',
    name: '却下テスト会場',
  }, organizerSession);
  const rejectedRequest = (await json(rejectedRequestResponse)).venueRequest;
  assert.equal(rejectedRequestResponse.status, 201);
  assert.equal((await request(`/api/admin/venue-requests/${rejectedRequest.id}`, {
    status: 'rejected',
  }, adminSession, 'PATCH')).status, 400);
  assert.equal((await request(`/api/admin/venue-requests/${rejectedRequest.id}`, {
    status: 'rejected',
    adminNote: '公式情報を確認できませんでした。',
  }, adminSession, 'PATCH')).status, 200);

  const { raceId, ...standaloneRequestDetails } = requestDetails;
  const standaloneRequestResponse = await request('/api/organizer/venue-requests', {
    ...standaloneRequestDetails,
    location: '東京都世田谷区',
    name: '大会未指定の会場',
  }, organizerSession);
  const standaloneRequest = (await json(standaloneRequestResponse)).venueRequest;
  assert.equal(standaloneRequestResponse.status, 201);
  assert.equal(standaloneRequest.raceId, null);
  assert.equal(standaloneRequest.raceTitle, '大会未指定');
  assert.equal((await request(`/api/admin/venue-requests/${standaloneRequest.id}`, {
    status: 'approved',
  }, adminSession, 'PATCH')).status, 200);
});

test('admins can manage admin and organizer accounts with protected primary access', async () => {
  const { default: backend } = await import('./backend.mjs?admin-account-management');
  let version = 0;
  let state = { races: {}, accounts: { users: [], sessions: {} } };
  const DB = {
    async load() {
      return { version, state: structuredClone(state) };
    },
    async compareAndSwap(expectedVersion, nextState) {
      if (expectedVersion !== version) return false;
      state = structuredClone(nextState);
      version += 1;
      return true;
    },
  };
  const env = { DB, ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'admin-password-123' };
  const request = async (path, body, session, method = body ? 'POST' : 'GET') => backend.fetch(new Request(`https://example.test${path}`, {
    method,
    headers: {
      ...(body ? { 'content-type': 'application/json' } : {}),
      ...(session ? { 'x-sokuho-session': session } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  }), env);
  const json = async (response) => response.json();

  await request('/api/auth/me');
  const login = await request('/api/auth/login', {
    email: env.ADMIN_EMAIL,
    password: env.ADMIN_PASSWORD,
    expectedRole: 'admin',
  });
  const adminSession = login.headers.get('x-sokuho-session');

  const createAdminResponse = await request('/api/admin/admins', {
    name: '管理者2',
    email: 'ADMIN2@example.com',
  }, adminSession);
  const { admin, temporaryPassword: adminTemporaryPassword } = await json(createAdminResponse);
  assert.equal(createAdminResponse.status, 201);
  assert.equal(admin.email, 'admin2@example.com');
  assert.equal(admin.isPrimary, false);
  assert.equal(adminTemporaryPassword.length, 24);
  assert.equal((await request('/api/admin/admins', {
    name: '重複',
    email: 'ADMIN2@example.com',
  }, adminSession)).status, 409);

  const newAdminLogin = await request('/api/auth/login', {
    email: admin.email,
    password: adminTemporaryPassword,
    expectedRole: 'admin',
  });
  const newAdminSession = newAdminLogin.headers.get('x-sokuho-session');
  assert.equal((await json(newAdminLogin)).user.mustChangePassword, true);
  assert.equal((await request('/api/admin/summary', undefined, newAdminSession)).status, 403);
  assert.equal((await request('/api/auth/password/change', {
    password: 'additional-admin-password-456',
  }, newAdminSession)).status, 200);
  assert.equal((await request('/api/admin/summary', undefined, newAdminSession)).status, 200);

  const adminEditResponse = await request(`/api/admin/admins/${admin.id}`, {
    name: '管理者2更新',
    email: 'updated-admin@example.com',
  }, adminSession, 'PATCH');
  assert.equal(adminEditResponse.status, 200);
  assert.equal((await json(adminEditResponse)).admin.email, 'updated-admin@example.com');
  assert.equal((await json(await request('/api/auth/me', undefined, newAdminSession))).user, null);
  const updatedAdminLogin = await request('/api/auth/login', {
    email: 'updated-admin@example.com',
    password: 'additional-admin-password-456',
    expectedRole: 'admin',
  });
  assert.equal(updatedAdminLogin.status, 200);
  const updatedAdminSession = updatedAdminLogin.headers.get('x-sokuho-session');
  const primaryId = (await json(await request('/api/admin/summary', undefined, adminSession))).admins
    .find((item) => item.isPrimary).id;
  assert.equal((await request(`/api/admin/admins/${primaryId}`, undefined, updatedAdminSession, 'DELETE')).status, 403);
  assert.equal((await request(`/api/admin/admins/${admin.id}`, undefined, adminSession, 'DELETE')).status, 200);
  assert.equal((await json(await request('/api/auth/me', undefined, newAdminSession))).user, null);

  const createOrganizerResponse = await request('/api/admin/organizers', {
    name: '運営者2',
    affiliation: '北関東陸上連盟',
    email: 'organizer2@example.com',
  }, adminSession);
  const { organizer, temporaryPassword: organizerTemporaryPassword } = await json(createOrganizerResponse);
  assert.equal(createOrganizerResponse.status, 201);
  const organizerLogin = await request('/api/auth/login', {
    email: organizer.email,
    password: organizerTemporaryPassword,
    expectedRole: 'organizer',
  });
  const organizerSession = organizerLogin.headers.get('x-sokuho-session');
  assert.equal((await json(organizerLogin)).user.mustChangePassword, true);
  const organizerEditResponse = await request(`/api/admin/organizers/${organizer.id}`, {
    name: '運営者2更新',
    affiliation: '関東陸上連盟',
    email: 'organizer2-updated@example.com',
  }, adminSession, 'PATCH');
  assert.equal(organizerEditResponse.status, 200);
  assert.equal((await json(organizerEditResponse)).organizer.affiliation, '関東陸上連盟');
  assert.equal((await json(await request('/api/admin/summary', undefined, adminSession))).organizers[0].affiliation, '関東陸上連盟');
  assert.equal((await json(await request('/api/auth/me', undefined, organizerSession))).user, null);
  assert.equal((await request(`/api/admin/organizers/${organizer.id}`, undefined, adminSession, 'DELETE')).status, 200);
});

test('subadmins can use their assigned tools but cannot manage administrators or maintenance', async () => {
  const { default: backend } = await import('./backend.mjs?subadmin-access');
  let version = 0;
  let state = { races: {}, accounts: { users: [], sessions: {} } };
  const DB = {
    async load() {
      return { version, state: structuredClone(state) };
    },
    async compareAndSwap(expectedVersion, nextState) {
      if (expectedVersion !== version) return false;
      state = structuredClone(nextState);
      version += 1;
      return true;
    },
  };
  const env = { DB, ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'admin-password-123' };
  const request = async (path, body, session, method = body ? 'POST' : 'GET') => backend.fetch(new Request(`https://example.test${path}`, {
    method,
    headers: {
      ...(body ? { 'content-type': 'application/json' } : {}),
      ...(session ? { 'x-sokuho-session': session } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  }), env);
  const json = async (response) => response.json();

  await request('/api/auth/me');
  const rootLogin = await request('/api/auth/login', {
    email: env.ADMIN_EMAIL,
    password: env.ADMIN_PASSWORD,
    expectedRole: 'admin',
  });
  const rootSession = rootLogin.headers.get('x-sokuho-session');
  const created = await request('/api/admin/subadmins', {
    name: '副管理者',
    affiliation: '運営本部',
    email: 'subadmin@example.com',
  }, rootSession);
  const { subadmin, temporaryPassword } = await json(created);
  assert.equal(created.status, 201);
  assert.equal(subadmin.affiliation, '運営本部');
  const updatedSubadmin = await request(`/api/admin/admins/${subadmin.id}`, {
    name: '副管理者',
    affiliation: '大会運営部',
    email: subadmin.email,
  }, rootSession, 'PATCH');
  assert.equal(updatedSubadmin.status, 200);
  assert.equal((await json(updatedSubadmin)).admin.affiliation, '大会運営部');

  const login = await request('/api/auth/login', {
    email: subadmin.email,
    password: temporaryPassword,
    expectedRole: 'admin',
  });
  const subadminSession = login.headers.get('x-sokuho-session');
  assert.equal((await json(login)).user.isSubadmin, true);
  assert.equal((await request('/api/admin/summary', undefined, subadminSession)).status, 403);
  assert.equal((await request('/api/auth/password/change', {
    password: 'subadmin-password-12345',
  }, subadminSession)).status, 200);

  const organizerRegistration = await request('/api/auth/register', {
    name: '大会主催者',
    email: 'race-owner@example.com',
    password: 'race-owner-password-123',
  });
  const organizerSession = organizerRegistration.headers.get('x-sokuho-session');
  const createdRaceResponse = await request('/api/races', { title: '管理境界テスト' }, organizerSession);
  const createdRace = await json(createdRaceResponse);
  assert.equal(createdRaceResponse.status, 201);
  assert.deepEqual(await json(await request('/api/races', undefined, subadminSession)), []);
  const subadminSnapshot = await json(await request(`/api/races/${createdRace.id}/snapshot`, undefined, subadminSession));
  assert.equal(subadminSnapshot.access.canManage, false);
  assert.equal(subadminSnapshot.access.canManageGroup, false);

  const summaryResponse = await request('/api/admin/summary', undefined, subadminSession);
  const summary = await json(summaryResponse);
  assert.equal(summaryResponse.status, 200);
  assert.equal(summary.isSubadmin, true);
  assert.deepEqual(summary.permissions, ['support', 'announcements', 'venues', 'organizers', 'races', 'audit', 'teams']);
  assert.deepEqual(summary.admins, []);
  assert.deepEqual(summary.teams, []);
  assert.equal((await request('/api/admin/admins', {
    name: '不許可',
    email: 'forbidden@example.com',
  }, subadminSession)).status, 403);
  assert.equal((await request('/api/admin/subadmins', {
    name: '不許可',
    affiliation: '本部',
    email: 'forbidden-subadmin@example.com',
  }, subadminSession)).status, 403);
  assert.equal((await request('/api/admin/maintenance', { enabled: true }, subadminSession)).status, 403);
  assert.equal((await request('/api/admin/announcements', {
    title: '更新案内',
    message: 'サブ管理者からのお知らせです。',
  }, subadminSession)).status, 201);
  assert.equal((await request('/api/admin/venues', {
    countryCode: 'JP',
    name: 'サブ管理者登録会場',
  }, subadminSession)).status, 201);
  assert.equal((await request('/api/admin/organizers', {
    name: '追加運営者',
    email: 'new-organizer@example.com',
  }, subadminSession)).status, 201);
});

test('maintenance blocks organizer APIs while preserving public race access and admin controls', async () => {
  const { default: backend } = await import('./backend.mjs?maintenance-mode');
  let version = 0;
  let state = { races: {}, accounts: { users: [], sessions: {} } };
  const DB = {
    async load() {
      return { version, state: structuredClone(state) };
    },
    async compareAndSwap(expectedVersion, nextState) {
      if (expectedVersion !== version) return false;
      state = structuredClone(nextState);
      version += 1;
      return true;
    },
  };
  const env = { DB, ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'admin-password-123' };
  const request = async (path, body, session, method = body ? 'POST' : 'GET') => backend.fetch(new Request(`https://example.test${path}`, {
    method,
    headers: {
      ...(body ? { 'content-type': 'application/json' } : {}),
      ...(session ? { 'x-sokuho-session': session } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  }), env);
  const json = async (response) => response.json();

  await request('/api/auth/me');
  const adminLogin = await request('/api/auth/login', {
    email: env.ADMIN_EMAIL,
    password: env.ADMIN_PASSWORD,
  });
  const adminSession = adminLogin.headers.get('x-sokuho-session');
  const registration = await request('/api/auth/register', {
    name: '運営者',
    email: 'maintenance-organizer@example.com',
    password: 'organizer-password-123',
  });
  const organizerSession = registration.headers.get('x-sokuho-session');
  const createdRace = await request('/api/races', {
    title: '公開中の大会',
    date: '2026-11-13',
  }, organizerSession);
  const race = await json(createdRace);
  assert.equal(createdRace.status, 201);

  assert.equal((await request('/api/admin/maintenance', { enabled: true }, organizerSession)).status, 403);
  const enable = await request('/api/admin/maintenance', {
    enabled: true,
    message: 'メンテナンス中です。復旧までお待ちください。',
  }, adminSession);
  assert.equal(enable.status, 200);
  assert.deepEqual(await json(await request('/api/maintenance')), {
    enabled: true,
    message: 'メンテナンス中です。復旧までお待ちください。',
  });
  assert.equal((await request('/api/organizer/portal', undefined, organizerSession)).status, 503);
  assert.equal((await request('/api/races', undefined, organizerSession)).status, 503);
  assert.equal((await request('/api/races', { title: '停止中の大会' }, organizerSession)).status, 503);
  assert.equal((await request(`/api/races/${race.id}/events`, { name: '男子100m', athletes: [{ name: '選手' }] }, organizerSession)).status, 503);
  assert.equal((await request('/api/auth/register', {
    name: '別の運営者',
    email: 'blocked-organizer@example.com',
    password: 'organizer-password-123',
  })).status, 503);

  const publicRace = await json(await request(`/api/races/${race.id}`));
  assert.equal(publicRace.id, race.id);
  const publicSnapshot = await json(await request(`/api/races/${race.id}/snapshot`, undefined, organizerSession));
  assert.deepEqual(publicSnapshot.access, {
    canManage: false,
    isOwner: true,
    isCollaborator: false,
    isAdmin: false,
    canManageGroup: true,
  });
  assert.equal(publicSnapshot.group, null);
  assert.equal((await request('/api/admin/summary', undefined, adminSession)).status, 200);
  const adminSnapshot = await json(await request(`/api/races/${race.id}/snapshot`, undefined, adminSession));
  assert.equal(adminSnapshot.access.canManage, true);
  const adminEventDuringMaintenance = await request(`/api/races/${race.id}/events`, {
    name: '管理者からの更新',
    athletes: [{ name: '確認選手' }],
  }, adminSession);
  assert.equal(adminEventDuringMaintenance.status, 201);

  const disable = await request('/api/admin/maintenance', { enabled: false, message: '作業中です' }, adminSession);
  assert.equal(disable.status, 200);
  assert.equal((await json(await request('/api/maintenance'))).enabled, false);
  assert.equal((await request('/api/races', undefined, organizerSession)).status, 200);
});

test('team profiles enforce ownership and consent, and admin deletion is audited', async () => {
  const { default: backend } = await import('./backend.mjs?team-profiles');
  let version = 0;
  let state = { races: {}, accounts: { users: [], sessions: {} } };
  const uploadedPhotos = new Map();
  const deletedPhotos = [];
  const DB = {
    async load() {
      return { version, state: structuredClone(state) };
    },
    async compareAndSwap(expectedVersion, nextState) {
      if (expectedVersion !== version) return false;
      state = structuredClone(nextState);
      version += 1;
      return true;
    },
    async uploadTeamPhoto(key, bytes, contentType) {
      uploadedPhotos.set(key, { bytes, contentType });
      return `https://photos.example.test/${key}`;
    },
    async deleteTeamPhoto(key) {
      deletedPhotos.push(key);
      uploadedPhotos.delete(key);
    },
  };
  const env = { DB, ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'admin-password-123' };
  const request = async (path, body, session, method = body ? 'POST' : 'GET') => backend.fetch(new Request(`https://example.test${path}`, {
    method,
    headers: {
      ...(body ? { 'content-type': 'application/json' } : {}),
      ...(session ? { 'x-sokuho-session': session } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  }), env);
  const json = async (response) => response.json();

  await request('/api/auth/me');
  const adminLogin = await request('/api/auth/login', {
    email: env.ADMIN_EMAIL,
    password: env.ADMIN_PASSWORD,
  });
  const adminSession = adminLogin.headers.get('x-sokuho-session');
  const ownerRegistration = await request('/api/auth/register', {
    name: 'チーム運営者',
    email: 'team-owner@example.com',
    password: 'team-owner-password-123',
  });
  const otherRegistration = await request('/api/auth/register', {
    name: '別の運営者',
    email: 'team-other@example.com',
    password: 'team-other-password-123',
  });
  const ownerSession = ownerRegistration.headers.get('x-sokuho-session');
  const otherSession = otherRegistration.headers.get('x-sokuho-session');

  const affiliationCodeResponse = await request('/api/admin/affiliation-codes', {
    code: 'TOKYO-HS',
    name: '東京都高等学校体育連盟',
  }, adminSession);
  assert.equal(affiliationCodeResponse.status, 201);
  const affiliationCode = (await json(affiliationCodeResponse)).affiliationCode;
  assert.equal((await request('/api/admin/affiliation-codes', {
    code: 'TOKYO-HS',
    name: '重複コード',
  }, adminSession)).status, 409);
  assert.equal((await request('/api/admin/affiliation-codes', {
    code: 'NOPE',
    name: '運営者による登録',
  }, ownerSession)).status, 403);

  const createdTeam = await request('/api/organizer/teams', {
    name: '東京都立○○高等学校 陸上競技部',
    shortName: '○○高校',
    region: '東京都・東京都立○○高等学校',
    affiliationCodeId: affiliationCode.id,
    description: 'チーム紹介',
  }, ownerSession);
  assert.equal(createdTeam.status, 201);
  const team = (await json(createdTeam)).team;
  assert.equal(team.shortName, '○○高校');
  assert.equal(team.region, '東京都');
  assert.equal(team.affiliation, '東京都高等学校体育連盟');
  assert.equal(team.affiliationCode, 'TOKYO-HS');
  assert.equal((await request(`/api/admin/affiliation-codes/${affiliationCode.id}`, undefined, adminSession, 'DELETE')).status, 409);

  const missingConsent = await request(`/api/organizer/teams/${team.id}/members`, {
    name: '未同意の選手',
    memberType: 'athlete',
    consentConfirmed: false,
  }, ownerSession);
  assert.equal(missingConsent.status, 400);

  const missingRosterFields = await request(`/api/organizer/teams/${team.id}/members`, {
    name: 'フリガナなし',
    memberType: 'athlete',
    gradeCategory: '高校2年',
    consentConfirmed: true,
  }, ownerSession);
  assert.equal(missingRosterFields.status, 400);

  const createdMember = await request(`/api/organizer/teams/${team.id}/members`, {
    name: '選手',
    nameKana: 'せんしゅ',
    memberType: 'athlete',
    gradeCategory: '高校2年',
    events: ['100m'],
    personalBests: '12.34\n11.98',
    consentConfirmed: true,
    photoConsent: false,
    photoData: 'data:image/jpeg;base64,AA==',
  }, ownerSession);
  assert.equal(createdMember.status, 400);

  const validMemberResponse = await request(`/api/organizer/teams/${team.id}/members`, {
    name: '選手',
    nameKana: 'せんしゅ',
    memberType: 'athlete',
    gradeCategory: '高校2年',
    events: ['100m'],
    personalBests: '12.34\n11.98',
    consentConfirmed: true,
    photoConsent: true,
    photoData: 'data:image/jpeg;base64,AA==',
  }, ownerSession);
  assert.equal(validMemberResponse.status, 201);
  const member = (await json(validMemberResponse)).member;
  assert.equal(member.nameKana, 'せんしゅ');
  assert.match(member.photoUrl, /^https:\/\/photos\.example\.test\//);
  assert.equal(uploadedPhotos.size, 1);

  assert.equal((await request(`/api/organizer/teams/${team.id}/members/${member.id}`, {
    name: '別の人',
    nameKana: 'べつのひと',
    memberType: 'athlete',
    gradeCategory: '高校2年',
    consentConfirmed: true,
  }, otherSession, 'PATCH')).status, 403);
  const publicTeamResponse = await request(`/api/teams/${team.id}`);
  assert.equal(publicTeamResponse.status, 200);
  const publicTeam = (await json(publicTeamResponse)).team;
  assert.equal(publicTeam.name, '東京都立○○高等学校 陸上競技部');
  assert.equal(publicTeam.shortName, '○○高校');
  assert.equal(publicTeam.region, '東京都');
  assert.equal(publicTeam.affiliation, '東京都高等学校体育連盟');
  const publicMember = publicTeam.members[0];
  assert.equal(publicMember.name, '選手');
  assert.equal(publicMember.nameKana, 'せんしゅ');
  assert.equal(publicMember.photoUrl, member.photoUrl);
  assert.equal('consentConfirmed' in publicMember, false);

  const updatedTeam = await request(`/api/organizer/teams/${team.id}`, {
    name: '東京都立○○高等学校 陸上競技部',
    shortName: '○○陸上部',
    region: '東京都',
    affiliation: '東京都高等学校体育連盟',
    affiliationCodeId: affiliationCode.id,
    description: '更新後の紹介',
  }, ownerSession, 'PATCH');
  assert.equal(updatedTeam.status, 200);
  const updatedTeamProfile = (await json(updatedTeam)).team;
  assert.equal(updatedTeamProfile.shortName, '○○陸上部');
  assert.equal(updatedTeamProfile.region, '東京都');
  assert.equal(updatedTeamProfile.affiliation, '東京都高等学校体育連盟');
  assert.equal(updatedTeamProfile.affiliationCode, 'TOKYO-HS');

  const adminSummary = await json(await request('/api/admin/summary', undefined, adminSession));
  assert.equal(adminSummary.teams[0].id, team.id);
  assert.equal(adminSummary.affiliationCodes[0].code, 'TOKYO-HS');
  assert.equal(adminSummary.teams[0].members[0].nameKana, 'せんしゅ');
  assert.equal((await request(`/api/admin/teams/${team.id}`, {
    name: '管理者からの編集',
  }, adminSession, 'PATCH')).status, 404);
  const adminTeamUpdate = await request(`/api/organizer/teams/${team.id}`, {
    name: team.name,
    shortName: team.shortName,
    region: team.region,
    affiliation: team.affiliation,
    affiliationCodeId: affiliationCode.id,
    description: '管理者による更新',
  }, adminSession, 'PATCH');
  assert.equal(adminTeamUpdate.status, 200);
  const adminAddedMember = await request(`/api/organizer/teams/${team.id}/members`, {
    name: '管理者追加選手',
    nameKana: 'かんりしゃついか',
    memberType: 'athlete',
    gradeCategory: '高校1年',
    consentConfirmed: true,
  }, adminSession);
  assert.equal(adminAddedMember.status, 201);
  const adminAddedMemberDetails = (await json(adminAddedMember)).member;
  const adminMemberUpdate = await request(`/api/organizer/teams/${team.id}/members/${adminAddedMemberDetails.id}`, {
    name: '管理者更新選手',
    nameKana: 'かんりしゃこうしん',
    memberType: 'athlete',
    gradeCategory: '高校1年',
    consentConfirmed: true,
  }, adminSession, 'PATCH');
  assert.equal(adminMemberUpdate.status, 200);
  assert.equal((await json(adminMemberUpdate)).member.nameKana, 'かんりしゃこうしん');
  assert.equal((await request(`/api/admin/teams/${team.id}/members/${member.id}`, undefined, adminSession, 'DELETE')).status, 200);
  assert.equal(deletedPhotos.length, 1);
  assert.equal(uploadedPhotos.size, 0);
  assert.equal((await request(`/api/admin/teams/${team.id}`, undefined, adminSession, 'DELETE')).status, 200);

  const finalSummary = await json(await request('/api/admin/summary', undefined, adminSession));
  assert.equal(finalSummary.teams.length, 0);
  assert.equal((await request(`/api/admin/affiliation-codes/${affiliationCode.id}`, undefined, adminSession, 'DELETE')).status, 200);
  assert.deepEqual(finalSummary.teamAuditLog.map((entry) => entry.action), ['team_deleted', 'member_deleted']);
  assert.equal(finalSummary.teamAuditLog[0].actor.name, '管理者');
});
