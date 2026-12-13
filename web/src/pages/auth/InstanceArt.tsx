export function InstanceArt() {
  return <div className="instance-art" aria-hidden="true">
    <svg viewBox="0 0 600 560" fill="none">
      <defs>
        <linearGradient id="instance-edge"><stop stopColor="#489fff" /><stop offset=".5" stopColor="#1578eb" /><stop offset=".51" stopColor="#0a5aca" /><stop offset="1" stopColor="#2f8fff" /></linearGradient>
        <linearGradient id="instance-face" x2=".85" y2="1"><stop stopColor="#61bbff" /><stop offset="1" stopColor="#0768e8" /></linearGradient>
        <g id="instance-node" stroke="currentColor">
          <path fill="var(--primary-soft)" d="M-40 0v10q0 3 4 5l30 17q6 4 12 0l30-17q4-2 4-5V0" />
          <path fill="var(--surface)" d="M-36-5q-8 5 0 10l30 17q6 4 12 0L36 5q8-5 0-10L6-22q-6-4-12 0Z" />
          <ellipse rx="10" ry="6" fill="#2389fa" stroke="none" />
        </g>
        <g id="instance-links">
          <path d="M-50 82 650 478M-50 478 650 82M120 30v148L-50 274m700 0-170-96V30M120 530V382L-50 286m700 0-170 96v148" stroke="currentColor" strokeWidth="1.4" />
          <use href="#instance-node" x="120" y="178" /><use href="#instance-node" x="480" y="178" />
        </g>
      </defs>
      <use href="#instance-links" />
      <use href="#instance-node" x="120" y="382" /><use href="#instance-node" x="480" y="382" />
      <g transform="translate(0 6)">
        <path d="M169.5 272v21q0 6 9.5 11l102 59q19 11 38 0l102-59q9.5-5 9.5-11v-21" fill="url(#instance-edge)" />
        <path d="M179 283q-19-11 0-22l102-59q19-11 38 0l102 59q19 11 0 22l-102 59q-19 11-38 0Z" fill="url(#instance-face)" stroke="#91ceff" strokeWidth="1.5" />
        <path fill="white" transform="matrix(1.55 .89 -1.55 .89 300 215)" d="M13 32.5 22 28v20.5L13 53V32.5Zm14.5-12.5 9-4.5v26l-9 4.5V20Zm14.5 7 9-4.5v18L42 45V27Z" />
      </g>
    </svg>
  </div>
}
