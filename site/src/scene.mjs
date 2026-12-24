// The homelab illustration: isometric SVG generated from plain x/y/z coordinates.
// Everything is slate; only status lights and the NAS cable take colour (style.css, [data-state]).
const S = 30, r = (n) => Math.round(n * 10) / 10;
const pt = (x, y, z = 0) => [r((x - y) * 0.866 * S), r((x + y) * 0.5 * S - z * S)];
const poly = (cls, ...ps) => `<path class="${cls}" d="M${ps.map((p) => p.join(' ')).join('L')}Z"/>`;
// Faces: top, left (+y side, faces the viewer's left), right (+x side).
const box = (x, y, z, w, d, h) =>
  poly('top', pt(x, y, z + h), pt(x + w, y, z + h), pt(x + w, y + d, z + h), pt(x, y + d, z + h)) +
  poly('left', pt(x, y + d, z), pt(x + w, y + d, z), pt(x + w, y + d, z + h), pt(x, y + d, z + h)) +
  poly('right', pt(x + w, y, z), pt(x + w, y + d, z), pt(x + w, y + d, z + h), pt(x + w, y, z + h));
const onLeft = (cls, x, y, z, w, h) => poly(cls, pt(x, y, z), pt(x + w, y, z), pt(x + w, y, z + h), pt(x, y, z + h));
const onRight = (cls, x, y, z, d, h) => poly(cls, pt(x, y, z), pt(x, y + d, z), pt(x, y + d, z + h), pt(x, y, z + h));
const shadow = (x, y, w, d) => poly('shadow', pt(x, y + d), pt(x + w, y + d), pt(x + w, y), pt(x + w + 0.7, y + 0.5), pt(x + w + 0.7, y + d + 0.6), pt(x + 0.5, y + d + 0.6));
const line = (...ps) => 'M' + ps.map((p) => pt(...p).join(' ')).join('L');
const led = (host, p, size = 4) => `<g class="led ${host}"><circle class="halo" cx="${p[0]}" cy="${p[1]}" r="${size * 3}"/><circle cx="${p[0]}" cy="${p[1]}" r="${size}"/></g>`;
const label = (host, x, y, z) => { const p = pt(x, y, z); return `<text class="name ${host}" x="${p[0]}" y="${p[1]}">${host}</text>`; };
const ellipse = (cls, x, y, z, rad) => { const p = pt(x, y, z); return `<ellipse class="${cls}" cx="${p[0]}" cy="${p[1]}" rx="${r(rad * S * 1.22)}" ry="${r(rad * S * 0.71)}"/>`; };

const CABLES = {
  forge: line([6.2, 6.5], [4.9, 6.5], [4.9, 3.2], [3.4, 3.2]),
  nas: line([8.4, 6], [8.4, 4.2]),
  router: line([9.8, 6.3], [13.2, 6.3], [13.2, 3.2]),
  mini: line([6.2, 7], [5.5, 7], [5.5, 8.2], [4.5, 8.2]),
  pi: line([9.8, 7.1], [10.7, 7.1], [10.7, 7.9], [11.7, 7.9]),
};

export function scene(title, desc, id) {
  let s = '';
  s += box(0, 0, -0.55, 15.2, 10.4, 0.55).replace('class="top"', 'class="desk"').replace('class="left"', 'class="desk-l"').replace('class="right"', 'class="desk-r"');
  s += shadow(1, 1, 2.4, 4.2) + shadow(7, 1, 3.2, 3.2) + shadow(12, 1, 2.4, 2.2) + shadow(6.2, 6, 3.6, 1.5) + shadow(1.9, 7, 2.6, 2.4) + shadow(11.7, 7.2, 1.7, 1.2);
  for (const [h, d] of Object.entries(CABLES)) s += `<path class="cable ${h}" d="${d}"/><path class="flow ${h}" d="${d}"/>`;
  // forge: tower with a vented side and glass panel
  s += box(1, 1, 0, 2.4, 4.2, 4.7);
  s += onRight('glass', 3.4, 1.5, 0.8, 3.2, 3.3);
  s += ellipse('fan', 2.2, 2.2, 4.7, 0.62) + ellipse('fan', 2.2, 3.9, 4.7, 0.62) + ellipse('hub', 2.2, 2.2, 4.7, 0.16) + ellipse('hub', 2.2, 3.9, 4.7, 0.16);
  for (let i = 0; i < 7; i++) s += onLeft('slot', 1.35, 5.2, 0.6 + i * 0.36, 1.7, 0.12);
  s += led('forge', pt(1.6, 5.2, 4.2));
  // nas: four drive bays
  s += box(7, 1, 0, 3.2, 3.2, 3.3);
  for (let i = 0; i < 4; i++) {
    s += onLeft('bay', 7.25 + i * 0.7, 4.2, 0.4, 0.58, 2.1) + onLeft('grip', 7.36 + i * 0.7, 4.2, 0.6, 0.36, 0.2);
    s += led('nas', pt(7.54 + i * 0.7, 4.2, 2.86), 2.8);
  }
  for (let i = 0; i < 5; i++) s += onRight('slot', 10.2, 1.5, 0.7 + i * 0.4, 2.2, 0.13);
  // router with two antennas
  const [a1, b1, a2, b2] = [pt(12.3, 1.2, 0.55), pt(12.3, 1.2, 2.7), pt(14.1, 1.2, 0.55), pt(14.1, 1.2, 2.7)];
  s += `<path class="ant" d="M${a1.join(' ')}L${b1.join(' ')}M${a2.join(' ')}L${b2.join(' ')}"/>` + box(12, 1, 0, 2.4, 2.2, 0.55);
  s += led('router', pt(12.5, 3.2, 0.28), 2.8);
  // switch
  s += box(6.2, 6, 0, 3.6, 1.5, 0.55);
  for (let i = 0; i < 7; i++) s += onLeft('bay', 6.45 + i * 0.44, 7.5, 0.14, 0.3, 0.26);
  // mini PC
  s += box(1.9, 7, 0, 2.6, 2.4, 1.05) + ellipse('fan', 3.2, 8.2, 1.05, 0.62) + onLeft('bay', 2.9, 9.4, 0.3, 0.5, 0.22) + onLeft('bay', 3.6, 9.4, 0.3, 0.5, 0.22);
  s += led('mini', pt(2.35, 9.4, 0.5));
  // Raspberry Pi: a bare board
  s += box(11.7, 7.2, 0, 1.7, 1.2, 0.18) + box(12.7, 7.3, 0.18, 0.55, 0.4, 0.3) + box(12.0, 7.55, 0.18, 0.5, 0.5, 0.1) + led('pi', pt(13.0, 8.15, 0.18), 3);
  s += label('forge', 1, 1, 5.05) + label('nas', 7, 1, 3.65) + label('router', 13.2, 1.2, 3.05) + label('mini', 1.9, 7, 1.4) + label('pi', 12.7, 7.2, 0.95);
  return `<svg class="lab" viewBox="-292 -148 706 572" role="img" aria-labelledby="${id}-t ${id}-d"><title id="${id}-t">${title}</title><desc id="${id}-d">${desc}</desc>${s}</svg>`;
}
