"use strict";
// Report form for members. It only files reports and lists the member's own ones with their
// review status. It shows no score or signals: the reporter needs "received, being reviewed",
// and the analysts make the call. DOM is built with textContent only.
(function () {
  const $ = (id) => document.getElementById(id);
  const PLATFORMS = [
    ["LINKEDIN", "LinkedIn"], ["EMAIL", "이메일"], ["TELEGRAM", "텔레그램"], ["KAKAO", "카카오톡"],
    ["DISCORD", "디스코드"], ["GITHUB", "GitHub"], ["X", "X (트위터)"], ["OTHER", "기타"],
  ];
  const TYPES = [
    ["JOB_OFFER", "채용·이직 제안"],
    ["CODING_TEST", "코딩 테스트·과제"],
    ["FILE_INSTALL", "파일·프로그램 설치나 실행"],
    ["LINK_CLICK", "링크 클릭"],
    ["CHANNEL_MOVE", "다른 메신저로 옮기자고 함"],
    ["INVESTMENT", "투자·코인 권유"],
    ["COLLAB", "협업·프로젝트 제안"],
    ["VIDEO_CALL_AVOID", "화상 통화를 피함"],
    ["UNSCHEDULED_CALL", "갑자기 통화하자고 재촉함"],
    ["DURING_CALL", "화상 통화 중에 요청함"],
    ["SCREEN_SHARE", "화면 공유 요청"],
    ["REMOTE_CONTROL", "원격 제어·원격 지원 프로그램 요청"],
    ["OTHER", "기타"],
  ];
  const STATUS = { NEW: "접수됨", IN_REVIEW: "검토 중", CLOSED: "검토 완료" };
  const MAX_MESSAGES = 200, MAX_URLS = 20, MAX_MESSAGE_CHARS = 10000;
  // The server accepts a report body up to 2 MiB (MAX_REPORT_BODY_BYTES); check it here first.
  const MAX_BODY_BYTES = 2 * 1024 * 1024;
  const TOO_LONG = "대화가 너무 깁니다. 신고 한 건은 약 2MB(한글 약 60만 자)까지 보낼 수 있습니다. 중요한 부분만 남겨 주세요.";
  const OUTBOUND = /^\s*(나|me)\s*[:：]\s*/i;

  let token = "";
  let msgTimer = null;

  function el(tag, props, ...kids) {
    const n = document.createElement(tag);
    if (props) for (const [k, v] of Object.entries(props)) {
      if (k === "class") n.className = v; else if (k === "text") n.textContent = v; else n.setAttribute(k, v);
    }
    for (const k of kids) if (k != null) n.append(k);
    return n;
  }
  function say(text, kind) {
    const m = $("msg"); m.textContent = text; m.className = "msg " + (kind || ""); m.hidden = false;
    clearTimeout(msgTimer); if (kind !== "err") msgTimer = setTimeout(() => (m.hidden = true), 7000);
  }
  const when = (iso) => { try { return new Date(iso).toLocaleString("ko-KR", { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" }); } catch (_) { return ""; } };

  // Server messages (English) that a reporter can act on, in Korean.
  function explain(status, body) {
    const m = (body && body.error && body.error.message) || "";
    if (status === 401) return "토큰이 잘못되었거나 만료되었습니다. 다시 입력하세요.";
    if (status === 403) return "이 토큰으로는 신고할 수 없습니다.";
    if (status === 413) return TOO_LONG;
    if (status === 429) return "1시간에 접수할 수 있는 신고 수를 넘었습니다. 잠시 뒤 다시 시도하세요.";
    if (/profile_url/.test(m)) return "상대 프로필 주소는 http:// 또는 https://로 시작해야 합니다.";
    if (/sender_email_domain/.test(m)) return "보낸 이메일 주소의 형식이 올바르지 않습니다.";
    if (/claimed_company_domain/.test(m)) return "회사 공식 도메인의 형식이 올바르지 않습니다 (예: acme.com).";
    if (/handle/.test(m)) return "상대 계정을 확인하세요 (1~300자).";
    if (/summary/.test(m)) return "상황 설명을 확인하세요 (1~5000자).";
    if (/first_contact/.test(m)) return "처음 연락 받은 날을 확인하세요.";
    if (/url/.test(m)) return "링크를 확인하세요 (http:// 또는 https://, 최대 20개).";
    if (/messages|body/.test(m)) return "메시지를 확인하세요 (최대 200개, 한 줄에 1만 자까지).";
    return m ? "접수하지 못했습니다: " + m : "접수하지 못했습니다 (" + status + ").";
  }
  async function api(path, opts) {
    const res = await fetch("/api/v1" + path, Object.assign({ headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" } }, opts));
    let body = null; try { body = await res.json(); } catch (_) { /* no body */ }
    if (!res.ok) { const e = new Error(explain(res.status, body)); e.status = res.status; throw e; }
    return body;
  }

  // ---- form ---------------------------------------------------------------------------------
  function fill() {
    for (const id of ["platform", "channel"]) {
      const s = $(id);
      if (id === "channel") s.append(el("option", { value: "", text: "처음과 같음" }));
      for (const [v, t] of PLATFORMS) s.append(el("option", { value: v, text: t }));
    }
    for (const [v, t] of TYPES) {
      $("types").append(el("label", { class: "check" }, el("input", { type: "checkbox", value: v }), " " + t));
    }
    $("first_contact").max = localDay(new Date());
  }
  function messages() {
    return $("messages").value.split(/\r?\n/).filter((l) => l.trim()).map((l) => {
      const out = OUTBOUND.test(l);
      return { direction: out ? "OUTBOUND" : "INBOUND", body: (out ? l.replace(OUTBOUND, "") : l).trim() };
    }).filter((m) => m.body);
  }
  function countMessages() {
    const n = messages().length;
    $("msg-count").textContent = "메시지 " + n + "개 (최대 " + MAX_MESSAGES + "개)";
    $("msg-count").classList.toggle("over", n > MAX_MESSAGES);
  }
  // YYYY-MM-DD of the reporter's own calendar (toISOString would give the UTC date, which in
  // Korea is still yesterday until 09:00).
  function localDay(d) {
    const p = (n) => String(n).padStart(2, "0");
    return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate());
  }
  // The picked day at local noon, but never later than now (today, before noon).
  function contactAt(day) {
    if (!day) return null;
    const t = new Date(day + "T12:00:00"), now = new Date();
    return (t > now ? now : t).toISOString();
  }
  const trimmed = (id) => $(id).value.trim();
  const opt = (id) => trimmed(id) || null;

  function build() {
    const handle = trimmed("handle"), summary = trimmed("summary");
    if (!handle) { $("handle").focus(); throw new Error("상대 계정을 적어 주세요."); }
    if (!summary) { $("summary").focus(); throw new Error("어떤 일이 있었는지 적어 주세요."); }
    const msgs = messages();
    if (msgs.length > MAX_MESSAGES) throw new Error("메시지는 " + MAX_MESSAGES + "개까지 보낼 수 있습니다. 중요한 부분만 남겨 주세요.");
    if (msgs.some((m) => m.body.length > MAX_MESSAGE_CHARS)) throw new Error("메시지 한 줄은 1만 자까지입니다.");
    const urls = $("urls").value.split(/\s+/).map((u) => u.trim()).filter(Boolean);
    if (urls.length > MAX_URLS) throw new Error("링크는 " + MAX_URLS + "개까지입니다.");
    if (urls.some((u) => !/^https?:\/\//i.test(u))) throw new Error("링크는 http:// 또는 https://로 시작해야 합니다.");
    const platform = $("platform").value;
    const day = $("first_contact").value;
    if (day && day > localDay(new Date())) { $("first_contact").focus(); throw new Error("처음 연락 받은 날은 오늘이나 그 이전이어야 합니다."); }
    const companyDomain = opt("company_domain");
    return {
      platform,
      handle,
      profile_url: opt("profile_url"),
      channel: $("channel").value || platform,
      first_contact_at: contactAt(day),
      summary,
      request_types: [...$("types").querySelectorAll("input:checked")].map((c) => c.value),
      attachments_received: $("attachments").checked,
      action_taken: opt("action_taken"),
      urls,
      snapshot: {
        claimed_company: opt("claimed_company"),
        claimed_title: opt("claimed_title"),
        sender_email_domain: opt("sender_email"),
        claimed_company_domain: companyDomain,
        claimed_company_domain_source: companyDomain ? ($("domain_verified").checked ? "VERIFIED" : "CONTACT") : null,
      },
      messages: msgs,
    };
  }

  async function submit(ev) {
    ev.preventDefault();
    let body;
    try { body = build(); } catch (e) { say(e.message, "err"); return; }
    const json = JSON.stringify(body);
    if (new TextEncoder().encode(json).length > MAX_BODY_BYTES) { say(TOO_LONG, "err"); return; }
    const btn = $("submit"); btn.disabled = true; btn.textContent = "접수 중…";
    try {
      const r = await api("/reports", { method: "POST", body: json });
      $("report").reset(); countMessages();
      $("report").hidden = true;
      $("done-id").textContent = String(r.report_id || "").slice(0, 8);
      $("done").hidden = false;
      $("msg").hidden = true;
      loadMine();
    } catch (e) {
      say(e.message, "err");
      if (e.status === 401) disconnect();
    } finally {
      btn.disabled = false; btn.textContent = "신고하기";
    }
  }

  // ---- my reports ---------------------------------------------------------------------------
  async function loadMine() {
    try {
      const r = await api("/reports?limit=20");
      const list = $("mine-list"); list.textContent = "";
      for (const it of r.items || []) {
        const st = STATUS[it.status] || it.status;
        list.append(el("li", null,
          el("span", { class: "who", text: it.handle }),
          el("span", { class: "muted", text: when(it.created_at) }),
          el("span", { class: "state " + String(it.status || "").toLowerCase(), text: st })));
      }
      $("mine-empty").hidden = (r.items || []).length > 0;
      // Analysts and admins get everyone's reports from the same endpoint; say so.
      $("mine-title").textContent = role() === "MEMBER" ? "내 신고" : "최근 신고 (분석가 토큰: 전체)";
      $("mine").hidden = false;
    } catch (e) {
      say(e.message, "err");
    }
  }

  // Role claim, for the list title only (the server decides what the token may see).
  function role() {
    try {
      const p = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
      return JSON.parse(atob(p + "===".slice((p.length + 3) % 4))).role || "";
    } catch (_) { return ""; }
  }

  // ---- session ------------------------------------------------------------------------------
  async function connect(ev) {
    ev.preventDefault();
    const t = $("token").value.trim();
    if (!t) return;
    token = t; $("token").value = "";
    try {
      await loadMine();
      if ($("mine").hidden) { token = ""; return; }
      $("login").hidden = true; $("session").hidden = false;
      $("gate").hidden = true; $("report").hidden = false; $("done").hidden = true;
      $("handle").focus();
    } catch (_) { token = ""; }
  }
  function disconnect() {
    token = "";
    $("login").hidden = false; $("session").hidden = true;
    $("gate").hidden = false; $("report").hidden = true; $("done").hidden = true; $("mine").hidden = true;
    $("mine-list").textContent = "";
  }

  fill();
  countMessages();
  $("login").addEventListener("submit", connect);
  $("disconnect").addEventListener("click", disconnect);
  $("report").addEventListener("submit", submit);
  $("report").addEventListener("reset", () => setTimeout(countMessages, 0));
  $("messages").addEventListener("input", countMessages);
  // a tab left open past midnight still offers the new day
  $("first_contact").addEventListener("focus", () => { $("first_contact").max = localDay(new Date()); });
  $("again").addEventListener("click", () => { $("done").hidden = true; $("report").hidden = false; $("handle").focus(); });
  $("mine-reload").addEventListener("click", loadMine);
})();
