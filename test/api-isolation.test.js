const should = require("should");
const sinon = require("sinon");
const API = require("../src/api");

const mk = () => new API({ clientID: "a", clientSecret: "b", callbackURL: "http://x/cb" });
const verify = (api) => api._strategy._verify;
const login = (api, req, token, refresh, user) =>
  new Promise((resolve) =>
    verify(api)(req, token, refresh, 3600, user, (e, u) => resolve(u))
  );
const run = (api, req) => new Promise((r) => api.setExpressVerify(req, {}, r));

describe("API per-request auth isolation", function () {
  let api, alice, bob, anon;
  beforeEach(async function () {
    api = mk();
    alice = { originalUrl: "/", query: {}, session: {} };
    bob = { originalUrl: "/", query: {}, session: {} };
    anon = { originalUrl: "/", query: {}, session: {} };
    // interleaved logins on the same shared instance
    await Promise.all([
      login(api, alice, "tA", "rA", { id: "alice" }),
      login(api, bob, "tB", "rB", { id: "bob" }),
    ]);
  });

  it("keeps each session's user and tokens separate", async function () {
    await run(api, alice);
    await run(api, bob);
    alice.user.id.should.equal("alice");
    alice.salla.token.should.equal("tA");
    alice.salla.refreshToken.should.equal("rA");
    bob.user.id.should.equal("bob");
    bob.salla.token.should.equal("tB");
    bob.salla.refreshToken.should.equal("rB");
  });

  it("leaves a request without a session unauthenticated", async function () {
    await run(api, anon);
    should.not.exist(anon.user);
    should.not.exist(anon.salla);
    should.not.exist(api.getToken(anon));
    should.not.exist(api.getToken({ originalUrl: "/" }));
    await run(api, { originalUrl: "/" }); // no session middleware at all
  });

  it("skips login and oauth routes", async function () {
    const req = { originalUrl: "/oauth/callback", session: alice.session };
    await run(api, req);
    should.not.exist(req.user);
  });

  it("rejects resource calls without an explicit token", async function () {
    const stub = sinon.stub(api._strategy._oauth2, "_request");
    for (const call of [
      () => api.getAllOrders(),
      () => api.getAllCustomers(),
      () => api.getResourceOwner(),
      () => api.fetchResource({ url: "u" }),
      () => api.requestNewAccessToken(),
    ]) {
      let err;
      await call().catch((e) => (err = e));
      should.exist(err);
    }
    stub.called.should.equal(false);
  });

  it("sends only the given token as Authorization header", async function () {
    const stub = sinon
      .stub(api._strategy._oauth2, "_request")
      .callsFake((m, u, h, a, b, cb) => cb(null, JSON.stringify({ data: [h.Authorization] })));
    (await api.getAllOrders(api.getToken(alice)))[0].should.equal("Bearer tA");
    (await api.getAllCustomers(api.getToken(bob)))[0].should.equal("Bearer tB");
    (await api.fetchResource({ url: "u", token: "tA" }))[0].should.equal("Bearer tA");
    stub.restore();
  });

  it("upstream error does not clear any session", async function () {
    const stub = sinon
      .stub(api._strategy._oauth2, "_request")
      .callsFake((m, u, h, a, b, cb) => cb(new Error("boom")));
    await api.getAllOrders("tA").catch(() => {});
    await api.getResourceOwner("tA").catch(() => {});
    await api.fetchResource({ url: "u", token: "tA" }).catch(() => {});
    await api.getAllCustomers("tA").catch(() => {});
    stub.restore();
    api.getToken(alice).should.equal("tA");
    api.getToken(bob).should.equal("tB");
  });

  it("logout only clears the owning session", function () {
    api.logout(alice);
    should.not.exist(api.getToken(alice));
    api.getToken(bob).should.equal("tB");
    api.logout(); // no req is a no-op
  });

  it("refresh only updates the owning session", async function () {
    const refresh = require("passport-oauth2-refresh");
    const stub = sinon
      .stub(refresh, "requestNewAccessToken")
      .callsFake((n, rt, cb) => cb(null, "tA2", "rA2"));
    await api.requestNewAccessToken(api.getRefreshToken(alice), alice);
    stub.restore();
    api.getToken(alice).should.equal("tA2");
    api.getRefreshToken(alice).should.equal("rA2");
    api.getToken(bob).should.equal("tB");
    api.getRefreshToken(bob).should.equal("rB");
  });

  it("refresh updates expires_in and keeps the refresh token when none is issued", async function () {
    const refresh = require("passport-oauth2-refresh");
    const stub = sinon
      .stub(refresh, "requestNewAccessToken")
      .callsFake((n, rt, cb) => cb(null, "tA2", undefined, 7200));
    await api.requestNewAccessToken(api.getRefreshToken(alice), alice);
    stub.restore();
    api.getToken(alice).should.equal("tA2");
    api.getRefreshToken(alice).should.equal("rA");
    alice.session.salla.expires_in.should.equal(7200);
  });

  it("refresh failure leaves sessions intact", async function () {
    const refresh = require("passport-oauth2-refresh");
    const stub = sinon
      .stub(refresh, "requestNewAccessToken")
      .callsFake((n, rt, cb) => cb(new Error("x")));
    let err;
    await api.requestNewAccessToken("rA", alice).catch((e) => (err = e));
    stub.restore();
    should.exist(err);
    api.getToken(alice).should.equal("tA");
  });

  it("onAuth callback still fires; setAccessToken without session is a no-op", async function () {
    const cb = sinon.spy();
    api.onAuth(cb);
    const r = { session: {} };
    await login(api, r, "t", "r", { id: 1 });
    cb.calledOnce.should.equal(true);
    api.setAccessToken({}, "t", "r").should.equal(api);
  });
});

describe("API with passport sessions", function () {
  // Simulate passport: `stored` is the login passport keeps in the session
  // (req.session.passport.user, removed on logout); `user` is what
  // passport.session() deserialized into req.user for this request.
  const withPassport = (req, stored, user = stored) => {
    delete req.salla; // each call simulates a new request on the same session
    if (stored === undefined) {
      if (req.session.passport) delete req.session.passport.user;
    } else {
      req.session.passport = { user: stored };
    }
    req.user = user;
    req.isAuthenticated = () => !!req.user;
    return req;
  };
  let api, alice;
  beforeEach(async function () {
    api = mk();
    alice = { originalUrl: "/", session: {} };
    await login(api, alice, "tA", "rA", { id: "alice" });
  });

  it("restores tokens while passport is logged in and keeps passport's req.user", async function () {
    const dbUser = { id: "alice", fromDb: true };
    withPassport(alice, "alice-id", dbUser);
    await run(api, alice);
    alice.salla.token.should.equal("tA");
    alice.user.should.equal(dbUser);
  });

  it("a passport logout that kept the session deletes the tokens", async function () {
    // e.g. req.logout({ keepSessionInfo: true }) or a custom logout:
    // passport removes its stored user, req.session.salla is still there
    withPassport(alice, "alice-id");
    await run(api, alice);
    withPassport(alice, undefined);
    await run(api, alice);
    should.not.exist(alice.user);
    should.not.exist(alice.salla);
    should.not.exist(alice.session.salla);
    should.not.exist(api.getToken(alice));
    should.not.exist(api.getRefreshToken(alice));
  });

  it("another user logging in on the same session does not get the tokens", async function () {
    // alice logs out keeping the session, bob logs in with another strategy
    withPassport(alice, "alice-id");
    await run(api, alice);
    withPassport(alice, "bob-id");
    await run(api, alice);
    should.not.exist(alice.salla);
    should.not.exist(alice.session.salla);
    should.not.exist(api.getToken(alice));
  });

  it("a Salla login on a logged-out session is never claimed by a later login", async function () {
    // passport has a session record but no login (e.g. after a logout) and
    // the Salla login did not create one (e.g. session: false)
    alice.session.passport = {};
    withPassport(alice, undefined);
    await run(api, alice);
    api.getToken(alice).should.equal("tA");
    // bob logs in on that session later: he does not get alice's tokens
    withPassport(alice, "bob-id");
    await run(api, alice);
    should.not.exist(alice.salla);
    should.not.exist(api.getToken(alice));
  });

  it("with passport, req.user is never filled from the Salla session", async function () {
    // e.g. setExpressVerify mounted before passport.session()
    withPassport(alice, "alice-id", null);
    await run(api, alice);
    alice.salla.token.should.equal("tA");
    should.not.exist(alice.user);
  });

  it("does not copy the serialized passport user into the Salla session", async function () {
    withPassport(alice, { id: "alice", email: "alice@example.com" });
    await run(api, alice);
    alice.session.salla.owner.should.match(/^[0-9a-f]{64}$/);
    JSON.stringify(alice.session.salla).should.not.match(/alice@example\.com/);
  });

  it("works with passport.initialize() but no passport sessions", async function () {
    // no req.session.passport at all: passport sessions are not used
    alice.user = undefined;
    alice.isAuthenticated = () => !!alice.user;
    await run(api, alice);
    alice.salla.token.should.equal("tA");
    api.getRefreshToken(alice).should.equal("rA");
    // a later passport login by someone else does not get them
    withPassport(alice, "bob-id");
    should.not.exist(api.getToken(alice));
    alice.session.salla.token.should.equal("tA");
  });

  it("setAccessToken without a passport login: usable, kept, never handed to a later login", async function () {
    const req = { originalUrl: "/", session: {}, isAuthenticated: () => false };
    api.setAccessToken(req, "tDb", "rDb", 3600, { id: "db" });
    api.getToken(req).should.equal("tDb");
    withPassport(req, "bob-id");
    should.not.exist(api.getToken(req));
    req.session.salla.refreshToken.should.equal("rDb");
  });

  it("setAccessToken while logged in binds to that login", async function () {
    const req = withPassport({ originalUrl: "/", session: {} }, "carol-id");
    api.setAccessToken(req, "tC", "rC");
    api.getToken(req).should.equal("tC");
    withPassport(req, undefined); // carol logs out, session kept
    should.not.exist(api.getToken(req));
    should.not.exist(req.session.salla);
  });

  it("keeps tokens when only req.user is missing (middleware order, deserialize error)", async function () {
    // passport's stored login is intact, req.user just isn't set yet
    withPassport(alice, "alice-id", null);
    await run(api, alice);
    alice.session.salla.token.should.equal("tA");
    api.getToken(alice).should.equal("tA");
    api.getRefreshToken(alice).should.equal("rA");
  });
});

describe("API strategy wiring", function () {
  it("a real strategy.authenticate() callback stores tokens in req.session (passReqToCallback)", async function () {
    const api = mk();
    const key = api._strategy._key;
    const req = { query: { code: "c1", state: "s1" }, session: { [key]: { state: "s1" } } };
    sinon.stub(api._strategy._oauth2, "getOAuthAccessToken").callsFake((code, params, cb) =>
      cb(null, "tReal", "rReal", 3600, {})
    );
    sinon.stub(api._strategy, "userProfile").callsFake((token, done) => done(null, { id: "u1" }));

    const user = await new Promise((resolve, reject) => {
      const strategy = Object.create(api._strategy);
      strategy.success = resolve;
      strategy.fail = (info) => reject(new Error("fail: " + JSON.stringify(info)));
      strategy.error = reject;
      strategy.redirect = () => reject(new Error("unexpected redirect"));
      strategy.authenticate(req, {});
    });

    user.id.should.equal("u1");
    req.session.salla.token.should.equal("tReal");
    req.session.salla.refreshToken.should.equal("rReal");
  });
});
