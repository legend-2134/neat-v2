// Scroll-driven interactive visual sections for the Neat redesign.
// Pure DOM construction throughout (no HTML string injection).

const $ = <T extends HTMLElement = HTMLElement>(s: string) => document.querySelector(s) as T;

export function pressGroup(group: HTMLElement, active: HTMLElement) {
  for (const child of Array.from(group.children)) {
    child.classList.toggle("up", child === active);
    child.setAttribute("aria-pressed", String(child === active));
  }
}

export function initVisualSections(onQuickXmrSwap: (solAmount: string) => void) {
  const calm = matchMedia("(prefers-reduced-motion:reduce)").matches;
  const seen = (el: HTMLElement) => {
    const r = el.getBoundingClientRect();
    return (innerHeight - r.top) / innerHeight;
  };

  // 1. Normal send / With Neat veil toggle
  let seeTouched = false;
  const pane = $("#pane");
  const seeSw = $("#seeSw");
  const see = (on: boolean) => {
    pane.classList.toggle("on", on);
    pressGroup(seeSw, seeSw.children[+on] as HTMLElement);
    for (const el of Array.from(pane.querySelectorAll<HTMLElement>("[data-o]"))) {
      el.textContent = on ? (el.dataset.n ?? "") : (el.dataset.o ?? "");
    }
  };
  see(false);
  seeSw.onclick = (e) => {
    const b = (e.target as HTMLElement).closest("button");
    if (b) {
      seeTouched = true;
      see(b === seeSw.children[1]);
    }
  };

  // 2. Interactive randomized non-round split visualizer
  let totalSol = 4.9557;
  let count = 0;
  let even = false;
  let nTouched = false;
  const rnd = (i: number) => {
    const x = Math.sin(i * 91.7 + 13.1) * 43758.5453;
    return x - Math.floor(x);
  };
  const tiles: HTMLSpanElement[] = [];
  const mix = (a: number[], b: number[], t: number) =>
    `rgb(${a.map((v, i) => Math.round(v + (b[i] - v) * t)).join(",")})`;

  function pieces(n: number, W: number, H: number): [number, number, number, number, number][] {
    if (even) {
      const R = Math.max(1, Math.min(n, Math.round(Math.sqrt(((n * H) / W) * (W < 560 ? 1 : 1.12)))));
      const P: [number, number, number, number, number][] = [];
      let y = 0;
      let i = 0;
      for (let r = 0; r < R; r++) {
        const e = Math.round((n * (r + 1)) / R);
        const c = e - i;
        const h = (H * c) / n;
        for (let k = 0; k < c; k++) P.push([(W * k) / c, y, W / c, h, P.length - 1]);
        y += h;
        i = e;
      }
      return P;
    }
    const P: [number, number, number, number, number][] = [[0, 0, W, H, -1]];
    while (P.length < n) {
      let b = 0;
      for (let i = 1; i < P.length; i++) if (P[i][2] * P[i][3] > P[b][2] * P[b][3]) b = i;
      const [x, y, w, h, q] = P[b];
      const r = W < 560 ? 0.43 + rnd(P.length * 3 + 5) * 0.14 : 0.36 + rnd(P.length * 3 + 5) * 0.28;
      if (w >= h) {
        P[b] = [x, y, w * r, h, q];
        P.push([x + w * r, y, w * (1 - r), h, b]);
      } else {
        P[b] = [x, y, w, h * r, q];
        P.push([x, y + h * r, w, h * (1 - r), b]);
      }
    }
    return P;
  }

  function put(e: HTMLElement, [x, y, w, h]: [number, number, number, number, number], g: number): [number, number] {
    const s = e.style;
    const nw = Math.max(1, w - g);
    const nh = Math.max(1, h - g);
    s.left = x + g / 2 + "px";
    s.top = y + g / 2 + "px";
    s.width = nw + "px";
    s.height = nh + "px";
    s.borderRadius = `calc(${Math.min(22, nw * 0.2, nh * 0.2).toFixed(1)}px*var(--k))`;
    return [nw, nh];
  }

  const cutBox = $("#cut");
  const numInput = $<HTMLInputElement>("#num");
  const numT = $("#numT");
  const pickOut = $("#pick");

  function cut(k: number) {
    count = k;
    const W = cutBox.clientWidth || 600;
    const H = cutBox.clientHeight || 300;
    const g = count > 40 ? (W < 560 ? 4 : 5) : 7;
    const P = pieces(count, W, H);
    const all = Math.round(totalSol * 1e4);
    const u = P.map((p) => Math.floor(((p[2] * p[3]) / (W * H)) * all + 1e-6));
    let left = all - u.reduce((a, b) => a + b, 0);
    for (let i = 0; left > 0; i = (i + 1) % count, left--) u[i]++;
    const amt = u.map((x) => x / 1e4);
    while (tiles.length > count) tiles.pop()?.remove();
    P.forEach((p, i) => {
      let e = tiles[i];
      if (!e) {
        e = document.createElement("span");
        const bEl = document.createElement("b");
        const sm = document.createElement("small");
        sm.textContent = `Wallet #${i + 1} · 30–40m staggered`;
        e.append(bEl, sm);
        const from = p[4] >= 0 ? tiles[p[4]] : undefined;
        if (from) e.style.cssText = from.style.cssText;
        cutBox.append(e);
        tiles.push(e);
        if (from && !calm) void e.offsetWidth;
      }
      const t = even || count === 1 ? 0.5 : Math.max(0, Math.min(1, ((p[2] * p[3] * count) / (W * H) - 0.6) / 0.85));
      e.style.setProperty("--c1", mix([20, 50, 128], [72, 138, 255], t));
      e.style.setProperty("--c2", mix([8, 24, 74], [34, 92, 232], t));
      const [w, h] = put(e, p, g);
      const pad = Math.min(18, w * 0.09);
      const room = w - 2 * pad;
      const big = room >= 128;
      const f = big ? Math.min(room / 5.9, h * 0.36, 118) : Math.max(12, Math.min(room / 2.5, h * 0.42, 23));
      const tiny = !big && f * 2.3 > room;
      e.className = big ? "b" : "";
      e.style.padding = `${big ? Math.min(16, h * 0.12) : 0}px ${pad}px`;
      const bNode = e.firstChild as HTMLElement;
      const sNode = e.lastChild as HTMLElement;
      bNode.style.fontSize = f.toFixed(1) + "px";
      bNode.textContent = big
        ? amt[i].toFixed(4) + " SOL"
        : tiny
          ? amt[i].toFixed(2).replace(/^0/, "")
          : amt[i].toFixed(2);
      sNode.hidden = !(big && h > f * 1.3 + 46);
      e.onpointerenter = () => {
        pickOut.textContent = `Wallet #${i + 1} gets ${amt[i].toFixed(4)} SOL`;
      };
    });
    numInput.value = String(count);
    numInput.style.setProperty("--f", ((count - 1) / 99) * 100 + "%");
    numT.textContent = count + (count === 1 ? " wallet" : " wallets");
    pickOut.textContent = totalSol.toFixed(4) + " SOL total";
  }

  cutBox.onpointerleave = () => {
    pickOut.textContent = totalSol.toFixed(4) + " SOL total";
  };
  numInput.oninput = (e) => {
    nTouched = true;
    cut(+(e.target as HTMLInputElement).value);
  };
  $("#how2").onclick = (e) => {
    const b = (e.target as HTMLElement).closest("button");
    if (b) {
      even = b === $("#how2").children[1];
      pressGroup($("#how2"), b);
      cut(count || 3);
    }
  };

  // 3. Interactive dwell timeline clock (pure DOM nodes)
  let fastZec = false;
  const t0 = new Date();
  const formatClock = (hoursOffset: number) =>
    new Date(+t0 + hoursOffset * 36e5).toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit" });

  function renderClockDom(el: HTMLElement, text: string) {
    const frag = document.createDocumentFragment();
    for (const ch of text) {
      if (ch >= "0" && ch <= "9") {
        const s = document.createElement("span");
        if (ch === "1") s.className = "o";
        s.textContent = ch;
        frag.append(s);
      } else if (ch === ":") {
        const s = document.createElement("span");
        s.className = "c";
        s.textContent = ":";
        frag.append(s);
      } else {
        frag.append(document.createTextNode(ch));
      }
    }
    el.replaceChildren(frag);
    el.setAttribute("aria-label", text);
  }

  function hour(p: number) {
    const [a, b] = fastZec ? [0.5, 4.0] : [0.5, 1.5];
    const span = fastZec ? 4.5 : 2.0;
    const h = Math.max(0, Math.min(1, (p - 0.06) / 0.86)) * span;
    const track = $(".track");
    const dot = $("#dot");
    const W = track.clientWidth || 600;
    const d = dot.offsetWidth || 36;
    const x = Math.max(d / 2 - 8, Math.min(W - d / 2 + 8, (h / span) * W));
    renderClockDom($("#now"), formatClock(h));
    dot.style.transform = `translateX(${x - d / 2}px)`;
    $(".stick").style.setProperty(
      "--x",
      track.getBoundingClientRect().left - $(".stick").getBoundingClientRect().left + x + "px",
    );
    const winEl = $("#win");
    Array.from(winEl.children).forEach((child, i) => {
      child.classList.toggle("in", h >= a + ((b - a) * (i + 0.72)) / 3.05);
    });
    $("#say").textContent =
      h < span * 0.02
        ? "Deposit from any Solana wallet or exchange"
        : h < a
          ? "Dwelling inside Zcash's $4B+ Ironwood shielded pool"
          : h < b - 0.001
            ? fastZec
              ? "Delivering to each destination wallet 30–40 min apart"
              : "Landing in auto-randomized non-round Native SOL legs"
            : "Complete — zero on-chain link to your source wallet";
  }

  function updateWin() {
    const [a, b] = fastZec ? [0.5, 4.0] : [0.5, 1.5];
    const span = fastZec ? 4.5 : 2.0;
    const winEl = $("#win");
    winEl.style.left = `calc(${(a / span) * 100}% + 5px)`;
    winEl.style.width = `calc(${((b - a) / span) * 100}% - 10px)`;
    $("#mk").style.left = (a / span) * 100 + "%";
    $("#mk").textContent = fastZec ? "Staggered 30–40m per wallet" : "Lands 30–90 min later";
    $("#end").textContent = fastZec ? "4.5 hours" : "2 hours";
  }

  $("#tSw").onclick = (e) => {
    const b = (e.target as HTMLElement).closest("button");
    if (b) {
      fastZec = b === $("#tSw").children[1];
      pressGroup($("#tSw"), b);
      updateWin();
      roll();
    }
  };

  // 4. Bottom Monero quick bar wired to live spot rates
  let solUsd = 60;
  let xmrUsd = 395;
  const xaInput = $<HTMLInputElement>("#xa");
  const xrOut = $("#xr");

  function drawXmrBar() {
    const solAmt = parseFloat(xaInput.value.replace(/,/g, "")) || 0;
    const netUsd = solAmt * solUsd * 0.985; // ~0.30% protocol fee + ~1.2% bridge & BasicSwap P2P spread
    const outXmr = xmrUsd > 0 ? netUsd / xmrUsd : 0;
    xrOut.textContent = outXmr > 0 ? outXmr.toFixed(4) : "0.0000";
    $("#xp").textContent = `1 SOL ≈ ${(solUsd / Math.max(xmrUsd, 1)).toFixed(4)} XMR`;
    xaInput.style.setProperty("--n", String(Math.max(1, xaInput.value.length)));
    xrOut.style.setProperty("--n", String(Math.max(1, (xrOut.textContent || "").length)));
  }

  xaInput.oninput = (e) => {
    const inp = e.target as HTMLInputElement;
    inp.value = inp.value.replace(/[^\d.,]/g, "");
    drawXmrBar();
  };
  $("#xgo").onclick = () => {
    onQuickXmrSwap(xaInput.value || "5");
  };

  function roll() {
    const a = seen(innerWidth < 981 ? $(".who") : pane);
    if (!seeTouched) {
      const on = calm || a > 0.6;
      if (on !== pane.classList.contains("on")) see(on);
    }
    if (!nTouched) {
      const b = Math.max(0, Math.min(1, (seen(cutBox) - 0.15) / 0.75));
      const k = calm ? 12 : Math.max(1, Math.round(1 + b * 11));
      if (k !== count) cut(k);
    }
    const T = $("#time").getBoundingClientRect();
    const denom = Math.max(1, T.height - innerHeight);
    hour(Math.max(0, Math.min(1, -T.top / denom)));
  }

  let tick = 0;
  addEventListener(
    "scroll",
    () => {
      if (!tick) {
        tick = requestAnimationFrame(() => {
          tick = 0;
          roll();
        });
      }
    },
    { passive: true },
  );
  addEventListener("resize", () => {
    cut(count || 3);
    updateWin();
    roll();
  });

  updateWin();
  drawXmrBar();
  cut(12);
  roll();

  return {
    updateTotalSol(sol: number) {
      if (Number.isFinite(sol) && sol > 0) {
        totalSol = sol;
        cut(count || 3);
      }
    },
    updateSpotPrices(newSolUsd: number, newXmrUsd?: number) {
      if (Number.isFinite(newSolUsd) && newSolUsd > 0) solUsd = newSolUsd;
      if (newXmrUsd && Number.isFinite(newXmrUsd) && newXmrUsd > 0) xmrUsd = newXmrUsd;
      drawXmrBar();
    },
  };
}
