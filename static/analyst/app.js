"use strict";
// Analyst screen. DOM is built with textContent only: report fields are attacker-controlled.
(function () {
  const $ = (id) => document.getElementById(id);
  const LEVELS = { LOW: "낮음", MEDIUM: "중간", HIGH: "높음", CRITICAL: "치명" };
  const VERDICTS = {
    TRUE_POSITIVE: ["정탐", "사칭·악성 요청이 확인됨"],
    FALSE_POSITIVE: ["오탐", "진짜 접촉으로 확인됨"],
    UNDETERMINED: ["판단 불가", "확인할 수 없음"],
  };
  const STATUS = { NEW: "신규", IN_REVIEW: "검토 중", CLOSED: "완료" };
  const THRESHOLDS = [30, 55, 80]; // MEDIUM, HIGH, CRITICAL start here
  const POLL_MS = 3000;

  let token = "";
  let cases = [];
  let selected = null; // case id
  let filter = "open";
  let msgTimer = null;
  let pollTimer = null;
  let polling = false;
  let sessionEpoch = 0;

  function el(tag, props, ...kids) {
    const n = document.createElement(tag);
    if (props) for (const [k, v] of Object.entries(props)) {
      if (k === "class") n.className = v; else if (k === "text") n.textContent = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v); else n.setAttribute(k, v);
    }
    for (const k of kids) if (k != null) n.append(k);
    return n;
  }
  function say(text, kind) {
    const m = $("msg"); m.textContent = text; m.className = "msg " + (kind || ""); m.hidden = false;
    clearTimeout(msgTimer); if (kind !== "err") msgTimer = setTimeout(() => (m.hidden = true), 9000);
  }
  const dot = (level) => el("span", { class: "dot " + (level || ""), "aria-hidden": "true" });
  const when = (iso) => { try { return new Date(iso).toLocaleString("ko-KR", { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" }); } catch (_) { return ""; } };

  // The server sends a fingerprint of the screen files it serves. A tab left open across a
  // deployment keeps running the old screen code (the token lives only in this tab, so people
  // avoid reloading); when the fingerprint changes, ask for a reload instead of silently
  // showing outdated buttons and texts.
  let uiVersion = null, staleShown = false;
  function checkUiVersion(v) {
    if (!v) return;
    if (uiVersion === null) { uiVersion = v; return; }
    if (v !== uiVersion && !staleShown) {
      staleShown = true;
      say("분석가 화면이 새 버전으로 바뀌었습니다. 이 탭은 이전 화면이라 버튼과 안내가 다를 수 있습니다. 새로고침(F5)한 뒤 토큰을 다시 입력하세요.", "err");
    }
  }
  async function api(path, opts) {
    const res = await fetch("/api/v1" + path, Object.assign({ headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" } }, opts));
    checkUiVersion(res.headers.get("X-UI-Version"));
    let body = null; try { body = await res.json(); } catch (_) { /* no body */ }
    if (res.status === 401) throw new Error("토큰이 잘못되었거나 만료되었습니다. 다시 입력하세요.");
    if (res.status === 403) {
      // a rule about this action (not the role) says why: show that instead of the generic text
      const why = body && body.error && body.error.message;
      if (why && /SSO token/.test(why)) throw new Error("회사 SSO로 로그인한 토큰만 투표할 수 있습니다. (공유 시크릿으로 만든 토큰은 한 사람임을 증명하지 못합니다)");
      if (why && /reporter cannot vote/.test(why)) throw new Error("본인이 신고한 케이스에는 투표할 수 없습니다.");
      if (why && /only analysts review/.test(why)) throw new Error("케이스 투표와 재검토는 분석가만 할 수 있습니다. 관리자 토큰으로는 투표하거나 다시 열 수 없습니다.");
      throw new Error("이 작업에 필요한 권한이 없는 토큰입니다.");
    }
    if (!res.ok) throw new Error((body && body.error && body.error.message) || ("요청 실패 (" + res.status + ")"));
    return body;
  }

  // ---- queue ----------------------------------------------------------------------------------
  const isOpen = (c) => c.status !== "CLOSED";
  function visible() { return cases.filter((c) => filter === "all" || (filter === "closed" ? !isOpen(c) : isOpen(c))); }
  function voteStatusText(c) {
    const vt = c.votes || { round: 1, quorum: 1, majority: 1, cast: 0, remaining: 1, my_verdict: null };
    const closed = c.status === "CLOSED";
    const myVerdictLabel = vt.can_review === false ? "관리자(투표 안 함)" : vt.my_verdict ? ((VERDICTS[vt.my_verdict] || [vt.my_verdict])[0]) : "미투표";
    if (closed) {
      // the tally is only sent once the case is closed (blind voting while it is open)
      const t = vt.tally;
      const split = t ? " · 정탐 " + (t.TRUE_POSITIVE || 0) + " · 오탐 " + (t.FALSE_POSITIVE || 0) + " · 판단 불가 " + (t.UNDETERMINED || 0) : "";
      return "투표 결과: " + vt.cast + "/" + vt.quorum + " (확정 완료" + (vt.round > 1 ? ", 재검토 " + vt.round + "차" : "") + ")" + split + " · 내 판정: " + myVerdictLabel;
    }
    return "투표 현황: 현재 " + vt.cast + "/" + vt.quorum + (vt.round > 1 ? " (재검토 " + vt.round + "차)" : "") + ", 같은 판정 " + vt.majority + "표가 모이면 확정 (남은 투표 최대 " + vt.remaining + "표) · 내 판정: " + myVerdictLabel
      + " · 다른 분석가의 판정은 확정 후 공개됩니다";
  }
  function caseKey(c) {
    const vt = c.votes || {};
    return [c.id, c.status, c.verdict, c.verdict_basis, c.score, c.level, vt.round, vt.cast, vt.remaining, vt.my_verdict].join("|");
  }
  function renderList() {
    $("n-open").textContent = cases.filter(isOpen).length;
    $("n-closed").textContent = cases.filter((c) => !isOpen(c)).length;
    for (const b of $("tabs").querySelectorAll("[data-f]")) b.setAttribute("aria-pressed", String(b.dataset.f === filter));
    const ul = $("cases");
    const focusedCase = ul.contains(document.activeElement) && document.activeElement.dataset ? document.activeElement.dataset.case : null;
    ul.replaceChildren();
    const rows = visible();
    $("empty").hidden = rows.length > 0;
    for (const c of rows) {
      const vt = c.votes;
      const voteTag = isOpen(c) && vt && vt.quorum > 1 ? " · " + vt.cast + "/" + vt.quorum : "";
      const state = isOpen(c) ? ((STATUS[c.status] || c.status) + voteTag) : ((VERDICTS[c.verdict] || [c.verdict || "완료"])[0]);
      const hi = c.level === "HIGH" || c.level === "CRITICAL";
      const li = el("li", { class: hi && isOpen(c) ? "hi" : "", role: "option", tabindex: "0", "aria-selected": String(c.id === selected), "data-case": c.id },
        dot(c.level),
        el("div", { class: "row-main" }, el("b", { text: c.handle }), el("span", { text: c.platform + " · " + state })),
        el("span", { class: "row-score", text: c.score == null ? "–" : String(Math.round(c.score)) }));
      li.addEventListener("click", () => openCase(c));
      li.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openCase(c); }
        else if (e.key === "ArrowDown" && li.nextElementSibling) { e.preventDefault(); li.nextElementSibling.focus(); }
        else if (e.key === "ArrowUp" && li.previousElementSibling) { e.preventDefault(); li.previousElementSibling.focus(); }
      });
      ul.append(li);
      if (focusedCase && c.id === focusedCase) li.focus();
    }
  }
  async function loadCases() {
    const epoch = sessionEpoch;
    try {
      const data = await api("/cases");
      if (epoch !== sessionEpoch || !token) return;
      cases = data.items;
      renderList();
    }
    catch (e) {
      if (epoch === sessionEpoch) say(e.message, "err");
      throw e;
    }
  }
  async function pollCases() {
    if (!token || polling || document.visibilityState === "hidden") return;
    polling = true;
    const epoch = sessionEpoch;
    try {
      const prevById = new Map(cases.map((c) => [c.id, c]));
      const prevSig = cases.map(caseKey).join(";");
      const fresh = (await api("/cases")).items;
      if (epoch !== sessionEpoch || !token) return;
      const nextSig = fresh.map(caseKey).join(";");
      const newCount = prevById.size > 0 ? fresh.filter((c) => !prevById.has(c.id)).length : 0;
      cases = fresh;
      if (prevSig !== nextSig) renderList();
      if (newCount > 0) say("새 신고 " + newCount + "건이 접수되었습니다", "ok");
      if (selected) {
        const prev = prevById.get(selected);
        const cur = fresh.find((c) => c.id === selected);
        if (cur && prev) {
          const vs = $("detail").querySelector(".vote-status");
          if (vs) vs.textContent = voteStatusText(cur);
          const prevRound = (prev.votes && prev.votes.round) || 1;
          const curRound = (cur.votes && cur.votes.round) || 1;
          if (prev.status !== cur.status || prevRound !== curRound || prev.score !== cur.score) {
            await openCase(cur);
          }
        }
      }
    } catch (_) { /* background poll keeps quiet unless user interacts */ }
    finally { polling = false; }
  }

  // ---- detail ---------------------------------------------------------------------------------
  async function openCase(c) {
    const epoch = sessionEpoch;
    selected = c.id; renderList();
    const box = $("detail"); box.classList.remove("enter");
    box.replaceChildren(el("p", { class: "muted pad", text: "불러오는 중" }));
    try {
      const r = await api("/reports/" + c.report_id);
      if (epoch !== sessionEpoch || !token || selected !== c.id) return;
      // a closed case also shows each analyst's vote and note side by side (sent only once closed)
      let ballots = null;
      if (c.status === "CLOSED") {
        try {
          const d = await api("/cases/" + c.id);
          if (epoch !== sessionEpoch || !token || selected !== c.id) return;
          ballots = (d.votes || {}).ballots || null;
        } catch (_) { /* the verdict is shown without them */ }
      }
      renderDetail(Object.assign({}, c, { ballots: ballots }), r);
    } catch (e) {
      if (epoch !== sessionEpoch || !token) return;
      box.replaceChildren(el("p", { class: "pad", text: e.message }));
      say(e.message, "err");
    }
  }

  // How the signals added up: segments sized by contribution, the largest in the accent, ticks
  // at the level thresholds. The total is capped at 100, so a longer sum is said so.
  function scoreCard(a) {
    const total = a.signals.reduce((t, s) => t + s.contribution, 0) || 1;
    const lead = a.signals.reduce((m, s) => (s.contribution > m ? s.contribution : m), 0);
    const fill = el("div", { class: "bar-fill" });
    for (const s of a.signals) {
      const seg = el("div", { class: "seg" + (s.contribution === lead ? " lead" : ""), title: s.rule + " +" + s.contribution });
      seg.style.flex = "0 0 " + Math.max(0, s.contribution) + "%"; // points, on the same 0-100 scale as the ticks
      fill.append(seg);
    }
    const track = el("div", { class: "bar-track", role: "img", "aria-label": "점수 " + Math.round(a.score) + " / 100" }, fill);
    const ticks = el("div", { class: "ticks" }, el("span", { text: "0" }));
    for (const t of THRESHOLDS) {
      const line = el("div", { class: "tickline" }); line.style.left = t + "%"; track.append(line);
      const lab = el("span", { text: String(t) }); lab.style.left = t + "%"; ticks.append(lab);
    }
    const end = el("span", { text: "100" }); end.style.left = "100%"; ticks.append(end);
    const card = el("div", { class: "score " + a.level },
      el("div", { class: "score-top" }, el("span", { class: "score-fig", text: String(Math.round(a.score)) }),
        el("span", { class: "score-lv" }, dot(a.level), el("span", { text: LEVELS[a.level] || a.level }))),
      track, ticks);
    if (total > 100) card.append(el("p", { class: "score-note", text: "신호 합계 " + Math.round(total) + " → 점수는 100까지만 올라갑니다 (눈금 밖은 잘림). 강조색은 가장 크게 더한 신호입니다." }));
    else card.append(el("p", { class: "score-note", text: "막대의 칸은 신호별 가산점(0~100 눈금)이고, 강조색은 가장 크게 더한 신호입니다." }));
    return card;
  }

  // The conversation the reporter attached. Message text comes from the attacker: textContent
  // only, and links stay plain text (never clickable) so nobody opens them from here.
  function conversation(r) {
    const msgs = r.messages || [];
    const wrap = el("section", { class: "convo" }, el("h3", { text: "받은 대화" + (msgs.length ? " " + msgs.length : "") }));
    if (!msgs.length) {
      const purged = r.retention_until && new Date(r.retention_until) < new Date();
      wrap.append(el("p", { class: "none", text: purged ? "보관기간이 지나 대화 원문이 파기되었습니다" : "신고자가 대화를 첨부하지 않았습니다" }));
      return wrap;
    }
    wrap.append(el("p", { class: "muted convo-note", text: "링크는 누를 수 없게 글자로만 보여 줍니다. 확인이 필요하면 격리된 환경에서 여세요." }));
    const list = el("ol", { class: "msgs" });
    for (const m of msgs) {
      const mine = m.direction === "OUTBOUND";
      list.append(el("li", { class: "msg-row" + (mine ? " out" : "") },
        el("span", { class: "who", text: (mine ? "신고자" : "상대") + (m.sent_at ? " · " + when(m.sent_at) : "") }),
        el("p", { class: "bubble", text: m.body == null ? "(내용 없음)" : m.body })));
    }
    wrap.append(list);
    return wrap;
  }

  function renderDetail(c, r) {
    const box = $("detail"); box.replaceChildren(); box.classList.add("enter");
    const a = r.assessment;
    box.append(el("div", { class: "head" },
      el("h2", { text: r.account.handle }),
      el("p", { class: "meta" }, el("span", { text: r.account.platform + " · " + r.channel }),
        el("span", { text: "접수 " + when(r.created_at) }), el("span", { class: "mono", text: "케이스 " + c.id }))));
    if (a) box.append(scoreCard(a)); else box.append(el("p", { class: "muted", text: "아직 평가가 없습니다" }));

    box.append(el("h3", { text: "신고 내용" }), el("p", { class: "summary", text: r.summary }));
    if (r.request_types && r.request_types.length) box.append(el("p", { class: "req", text: "요청 유형 " + r.request_types.join(" · ") + (r.attachments_received ? " · 첨부 수신" : "") }));
    if (r.action_taken) box.append(el("p", { class: "req", text: "신고자가 한 조치 " + r.action_taken }));
    box.append(conversation(r));

    const vt = c.votes || { round: 1, quorum: 1, majority: 1, cast: 0, remaining: 1, my_verdict: null, my_note: null, my_signal_feedback: {} };
    const closed = c.status === "CLOSED";
    // only analysts vote and reopen; an admin reads the case but does not judge it
    const reviewer = vt.can_review !== false;
    const feedback = Object.assign({}, (!closed && vt.my_signal_feedback) || {});
    box.append(el("h3", { text: "탐지된 신호" + (a && a.signals.length ? " " + a.signals.length : "") }));
    if (a && a.signals.length === 0) box.append(el("p", { class: "none", text: "탐지된 신호가 없습니다" }));
    else if (a) {
      const list = el("div", { class: "signals" });
      for (const s of a.signals) {
        const ctl = el("div", { class: "seg-ctl", role: "group", "aria-label": s.rule + " 신호가 맞았는지" });
        const choices = [["", "판단 안 함"], ["CORRECT", "신호가 맞음"], ["WRONG", "신호가 틀림"]];
        const initVal = feedback[s.rule] || "";
        const buttons = choices.map(([val, label]) => {
          const b = el("button", { type: "button", "aria-pressed": String(val === initVal), text: label });
          b.disabled = closed || !reviewer;
          b.addEventListener("click", () => {
            if (val) feedback[s.rule] = val; else delete feedback[s.rule];
            for (const x of buttons) x.setAttribute("aria-pressed", String(x === b));
          });
          return b;
        });
        ctl.append(...buttons);
        list.append(el("div", { class: "signal" },
          el("div", { class: "sig-row" }, el("div", { class: "sig-text" }, el("p", { text: s.explanation }), el("div", { class: "code", text: s.rule })),
            el("span", { class: "plus", text: "+" + s.contribution })),
          ctl,
          el("details", {}, el("summary", { text: "근거" }), el("pre", { text: JSON.stringify(s.evidence, null, 2) }))));
      }
      box.append(list);
    }
    if (a && a.recommended_actions && a.recommended_actions.length) {
      box.append(el("h3", { text: "확인 절차" }), el("ul", { class: "actions-list" }, ...a.recommended_actions.map((t) => el("li", { text: typeof t === "string" ? t : (t.text || JSON.stringify(t)) }))));
    }

    // ---- verdict (quorum voting; closed cases refuse further votes until an analyst reopens them; admins never vote or reopen)
    const panel = el("div", { class: "verdict" });
    panel.append(el("p", { class: "vote-status", text: voteStatusText(c) }));

    if (closed) {
      const finalLabel = (VERDICTS[c.verdict] || [c.verdict || "완료"])[0];
      const basisNote = c.verdict_basis === "NO_MAJORITY" ? " (세 판정이 갈려 과반 없음 → 판단 불가로 확정)" : "";
      panel.append(el("p", { class: "closed-note", text: "확정된 판정: " + finalLabel + basisNote + ". 닫힌 케이스는 판정을 바꿀 수 없으며, 분석가가 사유를 남기고 재검토로 다시 열면 투표를 처음부터 다시 받고, 재확정 시 재검토 알림이 전송됩니다." }));
      if (c.ballots && c.ballots.length > 1) {
        // the analysts' votes and reasons next to each other; ids are shortened, names are not sent
        const list = el("ul", { class: "ballots" });
        c.ballots.forEach((b, i) => {
          const fb = Object.entries(b.signal_feedback || {}).map(([rule, j]) => rule + (j === "CORRECT" ? " 맞음" : " 틀림")).join(", ");
          list.append(el("li", {},
            el("b", { text: "분석가 " + (i + 1) + " (" + String(b.analyst_id).slice(0, 8) + ") · " + ((VERDICTS[b.verdict] || [b.verdict])[0]) }),
            el("span", { text: b.note ? " — " + b.note : " — 메모 없음" }),
            fb ? el("div", { class: "code", text: "신호 판단: " + fb }) : ""));
        });
        panel.append(el("p", { class: "muted", text: "분석가별 판정과 근거 비교" }), list);
      }
      if (!reviewer) {
        panel.append(el("p", { class: "muted", text: "재검토는 분석가만 열 수 있습니다. 관리자 토큰으로는 다시 열거나 투표할 수 없습니다." }));
        box.append(el("h3", { text: "판정" }), panel);
        return;
      }
      const reason = el("textarea", { maxlength: "1000", placeholder: "재검토 사유 (필수, 5자 이상 — 예: 신고자가 추가 증거를 제출함)", "aria-label": "재검토 사유" });
      const reopen = el("button", { type: "button", text: "재검토를 위해 다시 열기 (분석가)" });
      reopen.addEventListener("click", async () => {
        const why = reason.value.trim();
        if (why.length < 5) { say("재검토 사유를 5자 이상 입력하세요. 사유 없이는 닫힌 케이스를 다시 열 수 없습니다.", "err"); reason.focus(); return; }
        reopen.disabled = true;
        try {
          await api("/cases/" + c.id, { method: "PATCH", body: JSON.stringify({ status: "IN_REVIEW", reason: why }) });
          say("케이스를 다시 열었습니다. 새 투표 라운드가 시작됩니다.", "ok");
          await loadCases(); const fresh = cases.find((x) => x.id === c.id); if (fresh) await openCase(fresh);
        } catch (e) { say(e.message, "err"); reopen.disabled = false; }
      });
      panel.append(reason, el("div", { class: "save-row" }, reopen));
    } else if (!reviewer) {
      panel.append(el("p", { class: "closed-note", text: "관리자는 투표하지 않습니다. 판정은 분석가 " + vt.quorum + "명 중 같은 판정 " + vt.majority + "표가 모이면 확정됩니다." }));
    } else if (vt.my_verdict) {
      // one vote per analyst per round: nothing left to do here until the case closes
      panel.append(el("p", { class: "closed-note", text: "이미 투표했습니다 (내 판정: " + ((VERDICTS[vt.my_verdict] || [vt.my_verdict])[0]) + "). 투표는 변경할 수 없으며, 다른 분석가의 투표로 과반이 모이면 케이스가 닫힙니다." }));
    } else {
      const fs = el("fieldset", { class: "opts" });
      fs.append(el("legend", { class: "muted", text: "판정 선택 (저장한 투표는 변경할 수 없습니다)" }));
      for (const [v, [label, meaning]] of Object.entries(VERDICTS)) {
        const input = el("input", { type: "radio", name: "verdict", value: v });
        if (vt.my_verdict === v) input.checked = true;
        fs.append(el("label", { class: "opt" }, input, el("div", {}, el("b", { text: label }), el("span", { text: meaning }))));
      }
      const note = el("textarea", { maxlength: "2000", placeholder: "판정 근거 (예: 공식 대표번호로 담당자 확인)", "aria-label": "판정 메모" });
      if (vt.my_note) note.value = vt.my_note;
      const defaultBtnText = "판정 저장";
      const save = el("button", { type: "button", class: "primary", text: defaultBtnText });
      const hint = el("span", { class: "hint", text: vt.quorum > 1
        ? "한 번 더 누르면 저장되며, 저장한 투표는 변경할 수 없습니다. 같은 판정이 과반(" + vt.majority + "/" + vt.quorum + ") 모이면 케이스가 닫히고 최종 판정 알림이 전송됩니다."
        : "한 번 더 누르면 저장됩니다. 접수 알림이 갔던 케이스는 저장 후 최종 판정 알림이 채널로 전송됩니다." });
      let armed = null;
      const reset = () => { armed = null; save.textContent = defaultBtnText; save.classList.remove("armed"); };
      save.addEventListener("click", async () => {
        const v = (fs.querySelector("input:checked") || {}).value;
        if (!v) { say("판정을 먼저 고르세요", "err"); return; }
        if (!armed) { // two clicks: a vote can close the case and notify the channel
          save.textContent = "저장 · " + VERDICTS[v][0]; save.classList.add("armed");
          armed = setTimeout(reset, 6000); return;
        }
        clearTimeout(armed); armed = null; save.disabled = true;
        try {
          const out = await api("/cases/" + c.id + "/verdict", { method: "POST", body: JSON.stringify({ verdict: v, note: note.value.trim() || null, signal_feedback: feedback, round: vt.round }) });
          const ov = out.votes || vt;
          if (out.status === "CLOSED") {
            say("판정이 확정되었습니다: " + ((VERDICTS[out.verdict] || [out.verdict])[0]) + " (" + ov.cast + "/" + ov.quorum + "). " + (out.alert_queued
              ? "최종 판정 알림을 보냈습니다. Slack 알림 채널에서 확인하세요."
              : "이 케이스는 최종 판정 알림 대상이 아닙니다 (접수 알림이 가지 않았거나, 알림이 꺼져 있음)."), "ok");
          } else {
            say("투표를 저장했습니다: 현재 " + ov.cast + "/" + ov.quorum + ", 남은 투표 최대 " + ov.remaining + "표 · 내 판정: " + ((VERDICTS[out.my_verdict] || [out.my_verdict])[0]) + ". 확정 전에는 알림이 가지 않습니다.", "ok");
          }
          await loadCases(); const fresh = cases.find((x) => x.id === c.id); if (fresh) await openCase(fresh);
        } catch (e) { say(e.message, "err"); save.disabled = false; reset(); }
      });
      panel.append(fs, note, el("div", { class: "save-row" }, save, hint));
    }
    box.append(el("h3", { text: "판정" }), panel);
  }

  // ---- session --------------------------------------------------------------------------------
  function connected(on) {
    $("app").hidden = !on; $("gate").hidden = on;
    $("login").hidden = on; $("session").hidden = !on;
    clearInterval(pollTimer); pollTimer = null;
    if (on) pollTimer = setInterval(pollCases, POLL_MS);
  }
  $("login").addEventListener("submit", async (e) => {
    e.preventDefault();
    sessionEpoch += 1;
    token = $("token").value.trim().replace(/^Bearer\s+/i, "");
    $("token").value = "";
    if (!token) return;
    try { await loadCases(); connected(true); say("연결되었습니다 (3초마다 실시간 자동 갱신)", "ok"); }
    catch (_) { sessionEpoch += 1; token = ""; connected(false); }
  });
  $("disconnect").addEventListener("click", () => {
    sessionEpoch += 1;
    token = ""; cases = []; selected = null; connected(false);
    $("detail").replaceChildren(el("p", { class: "muted pad", text: "왼쪽에서 케이스를 고르세요" }));
    $("token").focus();
  });
  $("tabs").addEventListener("click", (e) => { const f = e.target.closest("[data-f]"); if (f) { filter = f.dataset.f; renderList(); } });
  $("reload").addEventListener("click", () => loadCases().catch(() => {}));
  document.addEventListener("visibilitychange", () => {
    if (token && document.visibilityState === "visible") pollCases();
  });
})();
