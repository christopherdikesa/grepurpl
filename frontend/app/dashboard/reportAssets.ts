// Small embedded SVG assets keep the print report independent of external network requests.
const svgData = (svg: string) => "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg);

export const LOGO = svgData(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#a855f7"/><stop offset="1" stop-color="#4c1d95"/></linearGradient></defs><rect width="64" height="64" rx="16" fill="#1b1026"/><path d="M16 43V21h8v15h9v7H16zm21-22h11v7H37v-7zm0 11h15v7H37v-7z" fill="url(#g)"/></svg>'
);

export const ART = svgData(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 480"><defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#160d22"/><stop offset=".55" stop-color="#482064"/><stop offset="1" stop-color="#a855f7"/></linearGradient><radialGradient id="glow"><stop stop-color="#f5d0fe" stop-opacity=".85"/><stop offset="1" stop-color="#c084fc" stop-opacity="0"/></radialGradient></defs><rect width="1200" height="480" fill="url(#bg)"/><circle cx="850" cy="160" r="360" fill="url(#glow)"/><g fill="none" stroke="#f5d0fe" stroke-opacity=".35"><path d="M0 350Q250 80 520 300T1200 170"/><path d="M0 410Q280 140 560 360T1200 230"/><path d="M0 470Q300 200 600 420T1200 290"/></g><g fill="#fff" fill-opacity=".7"><circle cx="180" cy="100" r="3"/><circle cx="360" cy="210" r="2"/><circle cx="1020" cy="80" r="3"/><circle cx="740" cy="380" r="2"/></g></svg>'
);
