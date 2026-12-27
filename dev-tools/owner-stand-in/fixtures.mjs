// BATONLY-DEV-ONLY-STAND-IN: development and test tool; never part of a released page or app.
//
// The cards the stand-in offers, and the pieces it hands back. Made up; no real data.

export const SOMETHING_ELSE_ID = 'something-else';

export const CARDS = [
  {
    id: 'trip-plan',
    title: 'Plan a trip',
    sentence: [
      { text: 'Plan a ' },
      { gap: 'length', options: ['weekend', 'week', 'month'], value: 'weekend' },
      { text: ' trip to ' },
      { gap: 'place', options: ['the coast', 'the mountains', 'a city'], value: 'the coast' },
      { text: ' for ' },
      { gap: 'people', options: ['one person', 'two people', 'a family'], value: 'two people' },
      { text: '.' },
    ],
    allowsFile: false,
    pieceTitle: 'Your trip plan',
  },
  {
    id: 'summarise',
    title: 'Summarise a document',
    sentence: [
      { text: 'Summarise this ' },
      { gap: 'kind', options: ['article', 'report', 'letter'], value: 'article' },
      { text: ' in ' },
      { gap: 'size', options: ['three lines', 'one page'], value: 'three lines' },
      { text: '.' },
    ],
    allowsFile: true, // "+ Add a file" is shown only on a card whose switch is on
    pieceTitle: 'Your summary',
  },
  {
    // A gap that starts empty: the page has to say so before the card can be passed (C34).
    id: 'reply-draft',
    title: 'Draft a reply',
    sentence: [
      { text: 'Draft a ' },
      { gap: 'tone', options: ['friendly', 'formal'], value: '' },
      { text: ' reply.' },
    ],
    allowsFile: false,
    pieceTitle: 'Your reply',
  },
  {
    // As the real engine sends a card (C67): the owner's sentence, one gap with the owner's hint and starting word, and
    // no options: the friend types the words (card.md). Drafted by rule from the skill's name: "Use <name> for ...".
    id: 'trip-planner',
    title: 'Trip planner',
    sentence: [
      { text: 'Use Trip planner for ' },
      { gap: 'g0', hint: 'what you need', options: [], value: 'a weekend by the sea' },
      { text: '.' },
    ],
    allowsFile: false,
    pieceTitle: 'Your trip plan',
  },
];

export const SOMETHING_ELSE = { id: SOMETHING_ELSE_ID, title: 'Something else', pieceTitle: 'Your answer' };

export function cardById(id) {
  return CARDS.find((c) => c.id === id) ?? (id === SOMETHING_ELSE_ID ? SOMETHING_ELSE : null);
}

const SHORT = ['Day 1: arrive, walk the shore, an early dinner.', 'Day 2: the old harbour, then a slow afternoon.'];

// The text of a piece. `kind`: 'short' (default), 'long' (read in full on a phone), 'file'.
export function pieceText(kind, version, note) {
  const lines = kind === 'long' ? Array.from({ length: 60 }, (_, i) => `Line ${i + 1}: ${SHORT[i % 2]}`) : SHORT.slice();
  if (version > 1) lines.push(`Changed as asked (version ${version}): ${note || 'no note'}`);
  return lines.join('\n');
}

export function makePiece({ kind, card, version, note }) {
  const piece = {
    n: version,
    title: card.pieceTitle,
    text: pieceText(kind, version, note),
    tookSeconds: 180,
    webPages: 2,
  };
  // A piece that came back as a file (C37): only its name and kind, as the real engine gives them (C38); "Save" hands
  // over the file itself once the page has opened it (open_file, which the stand-in does not answer).
  if (kind === 'file') piece.file = { name: 'summary.txt', mediaType: 'text/plain' };
  return piece;
}
