(() => {
  const { sin, cos, PI, sqrt, max, min } = Math;
  const ink = "#0b2545";
  const lime = "#e2f646";
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");

  let grid = 144;
  const depth = new Float32Array(172 * 172);
  const light = new Float32Array(172 * 172);
  const density = new ResizeObserver(([entry]) => {
    const canvas = entry.target;
    const width = Math.min(entry.contentRect.width, entry.contentRect.height);
    if (!width) return;
    const ratio = Math.min(devicePixelRatio, 2);
    const spacing = Math.max(3.5, Math.round(width * ratio / 144));
    grid = Math.min(172, 2 * Math.round(width * ratio / (spacing * 2)));
    canvas.width = canvas.height = 2 * Math.round(width);
    const print = prints.find(item => item.canvas === canvas);
    print.scale = canvas.width / grid;
    draw(print);
  });
  function sculpture(ctx, time, mx, my) {
    const unit = grid / 144;
    const radius = 21 * unit;
    const phase = time * .18;
    const turn = .52 + .1 * sin(phase) + mx * .24;
    const tilt = .44 + .09 * sin(phase * 1.3) - my * .21;
    const pitch = .18 + .12 * cos(phase);
    depth.fill(-Infinity);
    for (let i = 0; i < 288; i++) {
      const t = i * PI / 144;
      const angle = 3 * t + phase;
      const r = unit * (39 + 5.4 * cos(angle));
      const x = r * cos(t + turn);
      const y = r * sin(t + turn);
      const z = unit * 17 * sin(angle);
      const v = y * cos(tilt) - z * sin(tilt);
      const w = y * sin(tilt) + z * cos(tilt);
      const cx = x * cos(pitch) + v * sin(pitch) + grid / 2;
      const cy = v * cos(pitch) - x * sin(pitch) + grid / 2;
      const left = Math.ceil(cx - radius);
      const top = Math.ceil(cy - radius);
      for (let py = top; py < cy + radius; py++) {
        const dy = cy - py;
        const span = radius * radius - dy * dy;
        const row = py * grid;
        for (let px = left; px < cx + radius; px++) {
          const dx = cx - px;
          if (span <= dx * dx) continue;
          const height = sqrt(span - dx * dx);
          const index = row + px;
          const surface = w + height;
          if (surface < depth[index]) continue;
          depth[index] = surface;
          const diffuse = (dx * .48 + dy * .76 + height * .45) / radius;
          const shade = min(1, max(0, (w / unit + 18) / 50));
          light[index] = min(1, .83 - diffuse * .64 - shade * .09);
        }
      }
    }

    ctx.fillStyle = ink;
    for (let y = 0; y < grid; y++) {
      ctx.beginPath();
      for (let x = 0; x < grid; x++) {
        const index = y * grid + x;
        if (depth[index] === -Infinity) continue;
        const size = light[index] * .66;
        const center = x + (y % 2) * .5;
        ctx.moveTo(center + size, y);
        ctx.arc(center, y, size, 0, 2 * PI);
      }
      ctx.fill();
    }
  }

  const paper = "#f5f3e9";
  const blue = "#20477a";
  const sage = "#80bf71";
  const sky = "#accadd";
  const steps = [...document.querySelectorAll("#workflow details")];
  const topics = [...document.querySelectorAll("#coverage details")];
  const check = document.getElementById("observer");
  const sample = document.getElementById("sample");
  const change = document.getElementById("change");
  const compact = matchMedia("(max-width: 820px)");
  const original = [12, 24, 18, 30, 21];
  const changedIndex = 2;
  const replay = [...original];
  const changedValue = 9;
  let difference = 0;

  function hasDifference() {
    return replay.some((value, i) => value !== original[i]);
  }

  function updateSample(step) {
    const changed = hasDifference();
    const messages = [
      "C:\\Users\\Ada\\Documents\\sales.csv",
      original.join(", "),
      "/home/ada/Documents/sales.csv",
      changed ? original[changedIndex] + " → " + replay[changedIndex] + " · exit 1" : ""
    ];
    sample.textContent = messages[step];
    document.querySelector(".bundle").hidden = step !== 1;
    change.hidden = step !== 3;
    change.textContent = changed ? "Restore the value" : "Change one value";
  }

  function rect(ctx, x, y, w, h, color, radius = 0) {
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.roundRect(x, y, w, h, radius);
    ctx.fill();
  }

  function circle(ctx, x, y, r, color) {
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.arc(x, y, r, 0, 2 * PI);
    ctx.fill();
  }

  function line(ctx, color, width, ...points) {
    ctx.beginPath();
    for (const [x, y] of points) ctx.lineTo(x, y);
    ctx.strokeStyle = color;
    ctx.lineWidth = width;
    ctx.lineJoin = "round";
    ctx.lineCap = "round";
    ctx.stroke();
  }

  function shape(ctx, color, ...points) {
    ctx.beginPath();
    for (const [x, y] of points) ctx.lineTo(x, y);
    ctx.closePath();
    ctx.fillStyle = color;
    ctx.fill();
  }

  function text(ctx, value, x, y, font, color = ink, align = "left") {
    ctx.fillStyle = color;
    ctx.font = font;
    ctx.textAlign = align;
    ctx.fillText(value, x, y);
  }

  function grain(ctx, x, y, w, h, color, density, spacing = 5) {
    ctx.save();
    ctx.clip();
    ctx.beginPath();
    for (let row = 0; row * spacing < h + spacing; row++) {
      const v = row * spacing;
      for (let u = row % 2 * spacing / 2; u < w + spacing; u += spacing) {
        const r = min(.7, density(u / w, v / h)) * spacing;
        if (r < .24) continue;
        ctx.moveTo(x + u + r, y + v);
        ctx.arc(x + u, y + v, r, 0, 2 * PI);
      }
    }
    ctx.fillStyle = color;
    ctx.fill();
    ctx.restore();
  }

  const emblem = new Path2D("M17.0 2.4 C22.5 2.4 26.2 5.4 27.3 9.7 L34.0 13.0 L25.5 17.3 C27.2 20.4 28.4 23.2 28.4 25.8 C28.4 30.2 24.4 33.6 18.4 33.6 H4.1 L7.7 29.6 L2.0 30.6 C3.8 23.8 5.2 17.2 6.5 12.2 C8.0 6.2 11.7 2.4 17.0 2.4 Z");
  const emblemInner = new Path2D("M14.4 12.1 C17.6 14.3 22.0 14.3 25.4 12.1 C23.8 14.0 22.6 15.8 22.6 17.6 C22.6 19.8 25.3 22.8 25.3 25.6 C25.3 28.9 22.2 30.8 17.8 30.8 H11.1 C13.9 27.4 15.7 22.6 15.7 17.4 C15.7 15.2 15.2 13.4 14.4 12.1 Z M19.75 8.45 A1.45 1.45 0 1 0 22.65 8.45 A1.45 1.45 0 1 0 19.75 8.45 Z");
  const trees = new Map();

  function mark(ctx, x, y, size, color) {
    ctx.save();
    ctx.translate(x - size / 2, y - size / 2);
    ctx.scale(size / 36, size / 36);
    ctx.fillStyle = color;
    ctx.fill(emblem);
    ctx.fillStyle = "#fdfdf9";
    ctx.fill(emblemInner);
    ctx.restore();
  }

  function plant(seed, narrow) {
    const key = seed + ":" + narrow;
    if (trees.has(key)) return trees.get(key);
    let state = seed;
    const random = () => {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      return state / 4294967296;
    };
    const w = narrow ? 96 : 320;
    const h = 300;
    const plate = document.createElement("canvas");
    plate.width = w;
    plate.height = h;
    const mask = plate.getContext("2d");
    const cx = w / 2;
    const cy = narrow ? 129 : 123;
    const ry = cy - 26;
    const rx = cx - (narrow ? 12 : 27);
    const fork = narrow ? 251 : 228;
    if (narrow) {
      mask.globalAlpha = .36;
      mask.beginPath();
      mask.ellipse(cx, cy, 26, 109, 0, 0, PI * 2);
      mask.fill();
      mask.globalAlpha = 1;
    }
    line(mask, ink, narrow ? 5 : 7, [cx, h], [cx, fork], [cx - 1, 166]);
    for (let i = 0; i < (narrow ? 55 : 106); i++) {
      const theta = i * 2.39996;
      const distance = i === 0 ? 0 : sqrt(random());
      const dx = rx * cos(theta) * distance * (1 + .075 * sin(5 * theta));
      const x = cx + dx;
      const y = i === 0 ? 21 : cy + ry * sin(theta) * distance - 7 * cos(theta * 4);
      const r = (narrow ? 6 : 12) + random() * (narrow ? 8 : 17);
      mask.globalAlpha = .42;
      line(mask, ink, 1 + random() * 2, [cx, fork - random() * 23], [cx + dx * .35, y + (fork - y) * .39], [x, y]);
      for (let j = 0; j < 32; j++) {
        const a = random() * 2 * PI;
        const d = r * sqrt(random());
        mask.globalAlpha = .12 + random() * .45;
        circle(mask, x + cos(a) * d, y + sin(a) * d, r * (.15 + random() * .41), ink);
      }
    }
    const pixels = mask.getImageData(0, 0, w, h).data;
    const pitch = narrow ? 5 : 4;
    const dots = new Path2D();
    for (let y = 1; y < h; y += pitch) {
      for (let x = cx - Math.floor(cx / pitch) * pitch; x < w; x += pitch) {
        const density = pixels[(Math.floor(y) * w + Math.round(x)) * 4 + 3] / 255;
        const strength = narrow ? .32 : .22;
        const r = pitch * density * (strength + y / h * .19 + .2 * (random() - .5) + .05 * sin(y * .09 + x * .14));
        if (r < .25) continue;
        dots.moveTo(x + r, y);
        dots.arc(x, y, r, 0, 2 * PI);
      }
    }
    const result = { dots, w, h, impressions: new Map() };
    trees.set(key, result);
    return result;
  }

  function tree(ctx, seed, x, baseline, width, height, colors, narrow = false) {
    const { dots, w, h, impressions } = plant(seed, narrow);
    const key = colors.join();
    if (!impressions.has(key)) {
      const layer = document.createElement("canvas");
      layer.width = w * 2;
      layer.height = h * 2;
      const brush = layer.getContext("2d");
      brush.scale(2, 2);
      const shade = brush.createLinearGradient(0, 0, w * .38, h * .86);
      colors.forEach((color, i) => shade.addColorStop(i / (colors.length - 1), color));
      brush.fillStyle = shade;
      brush.fill(dots);
      impressions.set(key, layer);
    }
    ctx.drawImage(impressions.get(key), x - width / 2, baseline - height, width, height);
  }

  function stock(ctx, x, y, width, height, color, radius = 17) {
    ctx.save();
    ctx.shadowColor = "rgba(4,24,43,.14)";
    ctx.shadowBlur = 22;
    ctx.shadowOffsetY = 12;
    ctx.shadowOffsetX = 2;
    rect(ctx, x, y, width, height, color, radius);
    ctx.restore();
    ctx.clip();
  }

  function masthead(ctx, name) {
    mark(ctx, 150, 35, 18, ink);
    ctx.save();
    ctx.letterSpacing = "-2.8px";
    text(ctx, name, 150, 103, "61px 'Times New Roman', serif", ink, "center");
    ctx.restore();
  }

  function orchard(ctx, baseline, size, compare, delta, time, recording) {
    const sweep = 150 - 120 * cos(time * 1.45);
    for (const [i, value] of original.entries()) {
      const x = 46 + i * 52;
      const amount = i === changedIndex ? value + (changedValue - value) * delta : value;
      const height = amount * size;
      const colors = compare ? [sage, "#347055", ink] : ["#739dc1", blue, ink];

      if (i === changedIndex && delta > 0) {
        ctx.save();
        ctx.globalAlpha = delta;
        rect(ctx, x - 24, baseline - value * size, 48, value * size + (compact.matches ? 10 : 30), lime, 12);
        tree(ctx, 251 + i, x, baseline, 53, value * size, ["#909e0a", "#abb92b"], true);
        ctx.restore();
      }
      tree(ctx, 251 + i, x, baseline, 51, height, colors, true);
      if (recording && Math.abs(sweep - x) < 55) {
        ctx.save();
        ctx.globalAlpha = 1 - Math.abs(sweep - x) / 55;
        tree(ctx, 251 + i, x, baseline, 51, height, [lime, sage, ink], true);
        ctx.restore();
      }
      if (!compact.matches) text(ctx, String(Math.round(amount)), x, baseline + 23, "18px 'Times New Roman', serif", ink, "center");
    }
  }

  function report(ctx, compare, delta, time, recording) {
    stock(ctx, 0, 0, 300, 380, paper);
    masthead(ctx, "sales.csv");
    orchard(ctx, compact.matches ? 355 : 328, compact.matches ? 7.5 : 6.6, compare, delta, time, recording);
  }

  function workflow(ctx, time, mx, my, step) {
    const lift = my * 6 + 3 * sin(time * 1.4);
    const flip = step === 2 ? -1 : 1;
    const color = flip === 1 ? lime : sage;
    ctx.translate(280 + mx * 7, 239 + lift);
    if (step === 1 || step === 3) {
      const compare = step === 3;
      if (compare) {
        ctx.save();
        ctx.rotate(-.117 + mx * .025);
        stock(ctx, -173, -190, 300, 380, lime);
        tree(ctx, 23, -49, 218, 390, 410, [sage, blue, ink]);
        ctx.restore();
        ctx.translate(20, 1);
      }
      ctx.rotate((compare ? .065 : -.028) + mx * .035);
      ctx.translate(-150, -190);
      report(ctx, compare, compare ? difference : 0, time, !compare);
      return;
    }

    const opening = .5 + .5 * sin(time * 1.2) - my * .6;
    ctx.rotate(-.081 * flip + mx * .03);
    ctx.save();
    ctx.scale(flip, 1);
    ctx.beginPath();
    ctx.moveTo(-179, 175);
    ctx.arcTo(-179, -92, -160, -92, 16);
    ctx.lineTo(-65, -92);
    ctx.bezierCurveTo(-47, -92, -48, -68, -30, -68);
    ctx.arcTo(179, -68, 179, -48, 16);
    ctx.lineTo(179, 175);
    ctx.fillStyle = flip === 1 ? "#b9ca25" : "#579057";
    ctx.fill();
    ctx.restore();

    ctx.save();
    ctx.beginPath();
    ctx.rect(-174, -229, 348, 405);
    ctx.clip();
    ctx.rotate(.1 * flip + mx * .04);
    ctx.translate(-150, -177 - 14 * opening);
    stock(ctx, 0, 0, 300, 380, paper);
    ctx.letterSpacing = "-2.8px";
    text(ctx, "sales.csv", 150, 96, "61px 'Times New Roman', serif", ink, "center");
    ctx.restore();

    ctx.translate(0, 187);
    ctx.transform(1, 0, -.058 * flip, 1 - opening * .05, 0, 0);
    stock(ctx, -184, -209, 368, 209, color, 16);
    const dyes = flip === 1 ? ["#96b32a", "#427852", ink] : ["#4f9c67", blue, ink];
    tree(ctx, 141, -184, 94, 314, 270, dyes);
    tree(ctx, 64, 179, 103, 303, 313, dyes);
    mark(ctx, 0, -100, 42, ink);
  }

  function source(ctx, time, mx, my) {
    ctx.translate(264 + mx * 7, 236 + my * 7);
    ctx.rotate(-.065 + .014 * sin(time));
    ctx.translate(-150, -190);
    ctx.save();
    stock(ctx, 0, 0, 300, 380, paper);
    masthead(ctx, "sales.cpp");
    tree(ctx, 53, 150, 384, 275, 251, [sage, "#437d72", ink]);
    ctx.restore();

    const x = 170 + 18 * sin(time * 1.18) + mx * 26;
    const y = 230 + 16 * cos(time * 1.18) + my * 19;
    ctx.save();
    ctx.translate(x, y);
    ctx.rotate(-1.02 + .055 * my);
    rect(ctx, -4, 84, 8, 40, ink, 3);
    rect(ctx, -11, 106, 22, 94, ink, 10);
    grain(ctx, -11, 106, 22, 105, lime, (u, v) => .47 - .56 * u, 3.5);
    ctx.restore();
    circle(ctx, x, y, 94, ink);
    circle(ctx, x, y, 88, paper);
    ctx.clip();
    ctx.save();
    ctx.translate(x, y);
    ctx.scale(1.56, 1.56);
    tree(ctx, 53, 150 - x, 384 - y, 275, 251, [sage, "#437d72", ink]);
    ctx.restore();
    rect(ctx, x - 92, y - 18, 184, 36, lime);
    text(ctx, "CreateFileW", x, y + 7, "21px Consolas, monospace", ink, "center");
  }

  function dependencies(ctx, time, mx, my) {
    ctx.translate(mx * 9, my * 9);
    const top = 104 + 6 * sin(time);
    const joint = 235;
    const branches = [-1, 1].map(side => ({
      side, x: 280 + 129 * side, end: 345 + side * 4 * cos(time)
    }));
    line(ctx, ink, 2, [280, top], [280, joint]);
    for (const { x, end } of branches) {
      line(ctx, ink, 2, [280, joint], [x, joint], [x, end]);
    }
    for (const { side, end } of branches) {
      const p = (time * .42 + (side > 0 ? .2 : 0)) % 1 * 3;
      const dx = 280 + side * 129 * max(0, min(1, p - 1));
      const dy = p < 1 ? top + (joint - top) * p : joint + (end - joint) * max(0, p - 2);
      circle(ctx, dx, dy, 9, ink);
      circle(ctx, dx, dy, 5, lime);
    }
    for (const { side, x, end } of branches) {
      block(ctx, x, end, side < 0 ? "libc.so.6" : "libm.so.6", paper);
    }
    block(ctx, 280, top, "sales", lime);
  }

  function block(ctx, x, y, label, color) {
    ctx.save();
    ctx.translate(x, y);
    stock(ctx, -102, -66, 204, 132, color, 14);
    tree(ctx, 354, -95, 126, 115, 140, [sage, blue, ink]);
    tree(ctx, 65, 106, 117, 117, 121, [sage, blue, ink]);
    ctx.letterSpacing = "-1px";
    text(ctx, label, 0, 8, label === "sales" ? "italic 46px 'Times New Roman', serif" : "30px 'Times New Roman', serif", ink, "center");
    ctx.restore();
  }

  function parcel(ctx, time, mx, my) {
    const progress = .5 - .5 * sin(time * 1.35 + .52);
    const angle = progress * 1.32;
    const reach = 85 * sin(angle);
    const height = 86 * cos(angle);
    ctx.translate(280 + mx * 10, 266 + my * 6);
    shape(ctx, ink, [-150, -42], [0, -111], [150, -42], [150, 101], [0, 169], [-150, 101]);
    ctx.save();
    ctx.beginPath();
    ctx.rect(-145, -264, 290, 305);
    ctx.clip();
    ctx.translate(0, -133 + 132 * progress);
    ctx.rotate(-.09);
    stock(ctx, -80, -96, 160, 182, paper, 12);
    text(ctx, "sales", 0, -40, "italic 41px 'Times New Roman', serif", ink, "center");
    tree(ctx, 53, 0, 87, 136, 119, [sage, blue, ink]);
    ctx.restore();
    for (const side of [-1, 1]) {
      const x = side * 150;
      shape(ctx, side === 1 ? blue : lime, [0, 27], [x, -42], [x, 102], [0, 171]);
      ctx.save();
      ctx.clip();
      if (side === 1) tree(ctx, 54, 152, 204, 303, 226, [sage, lime, paper]);
      else tree(ctx, 134, -158, 249, 380, 202, [sage, blue, ink]);
      ctx.restore();
      shape(ctx, side === 1 ? paper : "#c5dc14", [0, 27], [x, -42], [x + side * reach, -42 - height], [side * reach, 27 - height]);
      grain(ctx, min(0, x + side * reach), -42 - height, 150 + reach, 69 + height, ink, (u, v) => v * .33);
      line(ctx, ink, 1, [0, 27], [x, -42]);
    }
    ctx.transform(1, .46, 0, 1, -122, 21);
    text(ctx, ".deb", 0, 0, "italic 41px 'Times New Roman', serif");
  }

  function audio(ctx, t, center, amplitude) {
    for (let i = 0; i < 42; i++) {
      const h = 3 + amplitude * (.57 + .43 * sin(i * .22 - t * 1.9)) * (.25 + .75 * Math.abs(sin(i * .83 + t)));
      rect(ctx, 26 + i * 6, center - h, 4, 2 * h, ink, 2);
    }
  }

  function film(ctx, t, h) {
    ctx.save();
    rect(ctx, 20, 22, 260, h, ink, 6);
    ctx.clip();
    const offset = Math.floor(t * 6) * 4;
    for (let i = -1; i < 14; i++) {
      const x = 20 + i * 22 - offset % 22;
      for (const y of [27, 12 + h]) rect(ctx, x, y, 13, 5, paper, 1);
    }
    rect(ctx, 26, 38, 248, h - 32, sky);
    ctx.clip();
    const x = 138 + 81 * sin(t * .95);
    circle(ctx, x, 35 + .25 * h, h * .16, lime);
    for (let i = 0; i < 5; i++) {
      const height = (h - 28) * (.51 + original[i] / 65);
      tree(ctx, 66 + i, 37 + i * 56, h + 18, 110, height, [blue, ink]);
    }
    ctx.restore();
  }

  const traces = {
    Process(ctx, t) {
      rect(ctx, 22, 23, 256, 164, ink, 8);
      const phase = t ? t % 4 : 3;
      const command = "> sales".slice(0, 2 + Math.floor(phase * 7));
      text(ctx, command, 42, 67, "24px Consolas, monospace", paper);
      if (phase >= 1) text(ctx, "sales.csv", 42, 111, "24px Consolas, monospace", paper);
      if (phase >= 1.4) text(ctx, "exit 0", 42, 158, "24px Consolas, monospace", lime);
      ctx.globalAlpha = .5 + .5 * cos(t * 5);
      if (phase < 1) rect(ctx, 45 + command.length * 13.2, 47, 11, 23, lime);
      if (phase >= 1.4) rect(ctx, 135, 137, 11, 23, lime);
    },
    Filesystem(ctx, t) {
      text(ctx, "sales.csv", 150, 49, "36px 'Times New Roman', serif", ink, "center");
      for (const [i, value] of original.entries()) {
        tree(ctx, 251 + i, 46 + i * 52, 181, 47, value * 4, [blue, ink], true);
      }
      rect(ctx, 25 + 246 * (.5 - .5 * cos(t * 1.7)), 62, 1.5, 124, ink);
    },
    Preferences(ctx, t) {
      for (let i = 0; i < 3; i++) {
        const y = 50 + i * 55;
        const x = 150 + 78 * sin(i * 2 + t * 1.1);
        rect(ctx, 32, y - 4, 236, 8, blue, 4);
        rect(ctx, 32, y - 4, x - 32, 8, ink, 4);
        circle(ctx, x, y, 17, ink);
        circle(ctx, x, y, 12, lime);
      }
    },
    Services(ctx, t) {
      for (const side of [-1, 1]) {
        const y = 105 + 23 * side;
        line(ctx, blue, 3, [69, y], [231, y]);
        const x = 150 + side * 126 * ((t * .7) % 1 - .5);
        shape(ctx, ink, [x + 16 * side, y], [x - 10 * side, y - 13], [x - 10 * side, y + 13]);
      }
      for (const side of [-1, 1]) {
        rect(ctx, 131 + side * 100, 52, 38, 106, ink, 9);
        circle(ctx, 150 + side * 100, 76, 6, lime);
      }
    },
    Desktop(ctx, t) {
      rect(ctx, 24, 24, 252, 162, ink, 10);
      rect(ctx, 28, 53, 244, 129, paper, 6);
      for (let i = 0; i < 3; i++) circle(ctx, 40 + i * 15, 39, 4, paper);
      const press = .5 + .5 * cos(t * 2);
      rect(ctx, 82, 93, 136, 48, press > .84 ? sage : lime, 24);
      text(ctx, "Export", 150, 125, "23px Arial", ink, "center");
      ctx.translate(178 + (1 - press) * 48, 117 + (1 - press) * 39);
      shape(ctx, ink, [0, 0], [8, 40], [18, 26], [35, 24]);
    },
    Audio(ctx, t) { audio(ctx, t, 105, 73); },
    Video(ctx, t) { film(ctx, t, 166); },
    Graphics(ctx, t) {
      for (let row = -5; row <= 5; row++) {
        for (let col = -8; col <= 8; col++) {
          const distance = Math.hypot(row, col - 2 * sin(t));
          const color = distance < 2.2 ? lime : distance < 5 ? ink : distance < 5.7 ? blue : sky;
          rect(ctx, 143 + col * 15, 98 + row * 15, 13, 13, color, 1);
        }
      }
    },
    Multimedia(ctx, t) {
      film(ctx, t, 104);
      audio(ctx, t, 158, 25);
    },
    Enterprise(ctx, t) {
      line(ctx, ink, 4, [28, 118], [272, 118]);
      const progress = (t * .34) % 1;
      circle(ctx, 32 + 236 * progress, 118, 10, blue);
      const unlocked = max(0, sin((progress - .32) * PI * 3));
      ctx.beginPath();
      ctx.arc(150, 91 - unlocked * 19, 33, PI, PI * 2);
      ctx.strokeStyle = ink;
      ctx.lineWidth = 12;
      ctx.stroke();
      rect(ctx, 111, 91 - unlocked * 19, 12, 23, ink);
      rect(ctx, 177, 91 - unlocked * 19, 12, 9, ink);
      rect(ctx, 92, 95, 116, 75, ink, 12);
      circle(ctx, 150, 125, 10, lime);
      rect(ctx, 146, 128, 8, 20, lime);
    },
    Hardware(ctx, t) {
      const gap = max(0, 74 * sin(t * 1.8));
      rect(ctx, 12, 97, 106 - gap, 18, ink, 6);
      rect(ctx, 154 - gap, 76, 54, 58, sky);
      for (const y of [87, 113]) rect(ctx, 179 - gap, y, 14, 10, ink);
      rect(ctx, 96 - gap, 64, 70, 82, ink, 6);
      rect(ctx, 166, 50, 112, 110, blue, 12);
      circle(ctx, 246, 78, 8, gap < 5 ? lime : paper);
    }
  };

  function behavior(ctx, time, mx, my, name) {
    const spread = 1 + .036 * sin(time) - my * .045;
    for (const side of [-1, 1]) {
      ctx.save();
      ctx.translate(280 + side * 67 * spread, 240 + side * 92 * spread);
      ctx.rotate(.115 * side + mx * .06);
      ctx.translate(-150, -105);
      stock(ctx, 0, 0, 300, 210, side === 1 ? paper : lime);
      if (side === -1) tree(ctx, 59, 287, 294, 178, 171, [sage, blue, ink]);
      else tree(ctx, 67, 6, 266, 123, 132, [sage, blue, ink]);
      ctx.translate(25, 17);
      ctx.scale(.83, .83);
      traces[name](ctx, time);
      ctx.restore();
    }
  }

  function inspect(ctx, time, mx, my, name) {
    if (name === "source") source(ctx, time, mx, my);
    else if (name === "dependencies") dependencies(ctx, time, mx, my);
    else if (name === "parcel") parcel(ctx, time, mx, my);
    else behavior(ctx, time, mx, my, name);
  }
  const prints = [];
  let frame;
  let last = 0;

  function draw(print) {
    const { canvas, ctx, scale, scene, progress, target } = print;
    ctx.resetTransform();
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.save();
    ctx.scale(scale, scale);
    const offset = (1 - progress) ** 2;
    const direction = scene === target ? 1 : -1;
    if (offset) {
      ctx.translate(280, 240 + direction * offset * 22);
      ctx.rotate(-direction * offset * .05);
      ctx.scale(1 - offset * .09, 1 - offset * .09);
      ctx.translate(-280, -240);
    }
    print.paint(ctx, print.time, print.x, print.y, scene);
    ctx.restore();
    canvas.style.opacity = 1 - offset;
    if (print === example) result.style.opacity = 1 - offset;
  }

  function commit(print) {
    print.scene = print.target;
    if (print === example) {
      replay[changedIndex] = original[changedIndex];
      difference = 0;
      updateSample(print.scene);
    }
  }

  function settle(print) {
    if (print.scene !== print.target) commit(print);
    print.progress = 1;
    draw(print);
  }

  function choose(print, next) {
    if (next === print.target) return;
    print.target = next;
    if (reduced.matches || !print.visible) settle(print);
    else wake();
  }

  function moonPrint() {
    const disk = document.createElement("canvas");
    disk.width = disk.height = 600;
    const ctx = disk.getContext("2d");
    ctx.scale(2, 2);
    circle(ctx, 150, 150, 148, lime);
    grain(ctx, 0, 0, 300, 300, paper, (u, v) => .64 - v * .97 - u * .17);
    grain(ctx, 0, 0, 300, 300, ink, (u, v) => .83 * v ** 3 - .12 * (1 - u));
    return disk;
  }

  let moon;
  function landscape(ctx, time, mx, my) {
    const width = ctx.canvas.width / night.scale;
    const height = ctx.canvas.height / night.scale;
    const small = compact.matches;
    const scale = small ? min(width / 630, 440 / 560) : min(height / 600, width / 1080);
    if (!scale) return;
    const center = width * (small ? .5 : .749);
    const left = -center / scale;
    const right = (width - center) / scale;
    ctx.translate(center, height - 135 * scale);
    ctx.scale(scale, scale);

    ctx.imageSmoothingQuality = "high";
    for (let i = 1; i < 65; i++) {
      const x = sin(i * 39) * 405;
      const y = -65 - (i * 127 % 365);
      if (x < -315 && y < -110 || small && y < -385) continue;
      const r = 1.1 + .6 * sin(i + time);
      circle(ctx, x, y, r, sky);
      if (i % 9 === 0) {
        line(ctx, lime, 1.4, [x - r * 4, y], [x + r * 4, y]);
        line(ctx, lime, 1.4, [x, y - r * 4], [x, y + r * 4]);
      }
    }
    const drift = mx * 18 + sin(time * .28) * 4;
    moon ??= moonPrint();
    ctx.drawImage(moon, drift - 150, -354 + my * 13 + cos(time * .46) * 5, 300, 300);

    for (let layer = 0; layer < 3; layer++) {
      const points = [[left, 0]];
      for (let x = left; x < right + 5; x += 5) {
        const rise = min(1, max(0, (x + 615) / 460));
        const crest = 22 * sin(x * .021 + layer * 4) + 9 * cos(x * .038) + 2 * sin(x * .2);
        const y = 92 - layer * 33 + crest + min(120, Math.abs(x) * .34);
        points.push([x, -max(0, y * rise * rise - 16)]);
      }
      shape(ctx, ["#376b79", blue, "#102f53"][layer], ...points, [right + 5, 0]);
    }
    const dusk = [lime, sage, "#45866e", "#071c37"];
    tree(ctx, 23, -282, 0, 221, 227, dusk);
    tree(ctx, 141, -170, 0, 124, 109, dusk);
    tree(ctx, 253, 152, 0, 54, 185, dusk, true);
    tree(ctx, 251, 196, 0, 63, 223, dusk, true);
    tree(ctx, 64, 304, 0, 211, 253, dusk);

    rect(ctx, left, 0, right - left, 136, "#123762");
    for (let row = 0; row < 29; row++) {
      const y = 2 + row * (3.1 + row * .06);
      for (let i = -9; i <= 9; i++) {
        const phase = time * 1.6 + i * 7 + row * 21;
        const shimmer = .5 + .5 * sin(phase + 3 * sin(i * row * 3));
        const x = i * (16 + row * .38) + 11 * cos(phase * .7);
        const glow = Math.abs(x) + 62 * shimmer + row * 1.6;
        const size = (6 + row * .3) * (1.8 - shimmer);
        if (glow > 176) continue;
        rect(ctx, x + drift - size / 2, y, size, 1.6 + row * .054, glow < 77 ? lime : glow < 106 ? sage : blue, 2);
      }
    }
    const shore = "#071c37";
    for (const side of [-1, 1]) {
      ctx.save();
      ctx.scale(side, 1);
      const edge = side < 0 ? -left : right;
      ctx.beginPath();
      ctx.moveTo(94, 7);
      ctx.quadraticCurveTo(243, -22, edge, -9);
      ctx.lineTo(edge, 15);
      ctx.fillStyle = ink;
      ctx.fill();
      ctx.beginPath();
      ctx.moveTo(60, 137);
      ctx.bezierCurveTo(255, 60, 268, 98, edge, 34);
      ctx.lineTo(edge, 137);
      ctx.fillStyle = shore;
      ctx.fill();
      tree(ctx, side < 0 ? 64 : 53, 339, 147, 357, 200, ["#38729a", shore, shore]);
      ctx.restore();
    }
  }

  const active = print => print.visible && (!reduced.matches || print === hero);

  function tick(now) {
    frame = null;
    if (document.hidden || !prints.some(active)) return;
    if (now - last >= 1000 / 30 - 1) {
      const delta = min((now - last) / 1000, .065);
      last = now;
      for (const print of prints) {
        if (!active(print)) continue;
        if (print.scene !== print.target) {
          print.progress = max(0, print.progress - delta / .22);
          if (!print.progress) commit(print);
        } else {
          print.progress = min(1, print.progress + delta / .37);
        }
        if (print === example) {
          const goal = Number(hasDifference());
          difference += (goal - difference) * (1 - Math.exp(-delta * 12));
          if (Math.abs(goal - difference) < .001) difference = goal;
        }
        print.x += (print.targetX - print.x) * .12;
        print.y += (print.targetY - print.y) * .12;
        print.time += delta * (reduced.matches ? .4 : 1);
        draw(print);
      }
    }
    frame = requestAnimationFrame(tick);
  }

  function wake() {
    if (!frame) frame = requestAnimationFrame(tick);
  }

  const observer = new IntersectionObserver(entries => {
    for (const entry of entries) {
      const print = prints.find(item => item.canvas === entry.target);
      print.visible = entry.isIntersecting;
      if (!print.visible && (print.progress < 1 || print.scene !== print.target)) settle(print);
    }
    wake();
  });

  function add(id, paint, width, scene) {
    const canvas = document.getElementById(id);
    const ctx = canvas.getContext("2d");
    const print = {
      canvas, ctx, paint, scene, target: scene, progress: 1, scale: canvas.width / width,
      visible: false, time: 0, x: 0, y: 0, targetX: 0, targetY: 0
    };
    prints.push(print);
    canvas.parentElement.addEventListener("pointermove", event => {
      if (reduced.matches || event.pointerType === "touch") return;
      const rect = canvas.getBoundingClientRect();
      print.targetX = min(1, max(-1, (event.clientX - rect.left) * 2 / rect.width - 1));
      print.targetY = min(1, max(-1, (event.clientY - rect.top) * 2 / rect.height - 1));
    });
    canvas.parentElement.addEventListener("pointerleave", () => print.targetX = print.targetY = 0);
    observer.observe(canvas);
    return print;
  }

  const result = document.querySelector(".result");
  const hero = add("form", sculpture, grid);
  density.observe(hero.canvas);
  const example = add("case", workflow, 560, 0);
  const coverage = add("inspection", inspect, 560, "source");
  const night = add("landscape", landscape, 1600);
  const horizon = new ResizeObserver(([entry]) => {
    const { width, height } = entry.contentRect;
    if (!width || !height) return;
    night.scale = min(devicePixelRatio, 2);
    night.canvas.width = Math.round(width * night.scale);
    night.canvas.height = Math.round(height * night.scale);
    draw(night);
  });
  horizon.observe(night.canvas);
  compact.addEventListener("change", () => draw(example));

  function keepVisible(item, print) {
    if (!item.open) return;
    const illustration = print.canvas.parentElement;
    if (getComputedStyle(illustration).position !== "sticky") return;
    const top = illustration.getBoundingClientRect().bottom + 12;
    const rect = item.getBoundingClientRect();
    const shift = Math.min(rect.top - top, max(0, rect.bottom - innerHeight + 16));
    if (shift) window.scrollBy({ top: shift, behavior: reduced.matches ? "instant" : "smooth" });
  }

  function connect(items, print, selection) {
    items.forEach((item, index) => {
      item.addEventListener("toggle", () => {
        if (item.open) choose(print, selection(index));
      });
      item.querySelector("summary").addEventListener("click", () => {
        requestAnimationFrame(() => keepVisible(item, print));
      });
    });
    const index = items.findIndex(item => item.open);
    if (index >= 0) choose(print, selection(index));
  }

  connect(steps, example, index => index);
  connect(topics, coverage, index => ["source", check.value, "dependencies", "parcel"][index]);
  check.addEventListener("change", () => {
    if (topics[1].open) choose(coverage, check.value);
  });
  change.onclick = () => {
    replay[changedIndex] = hasDifference() ? original[changedIndex] : changedValue;
    updateSample(example.scene);
    if (reduced.matches) {
      difference = Number(hasDifference());
      draw(example);
    }
  };

  reduced.addEventListener("change", () => {
    if (reduced.matches) {
      difference = Number(hasDifference());
      settle(example);
      settle(coverage);
    }
    wake();
  });
  document.addEventListener("visibilitychange", wake);
  updateSample(example.scene);
  draw(example);
  draw(coverage);
})();
