const boardElement = document.querySelector("#chessboard");
const statusElement = document.querySelector("#turn-label");
const lastMoveElement = document.querySelector("#last-move");
const noticeElement = document.querySelector("#notice");
const moveListElement = document.querySelector("#move-list");
const moveCountElement = document.querySelector("#move-count");
const colorSelect = document.querySelector("#color-select");
const depthSelect = document.querySelector("#depth-select");
const levelGroup = document.querySelector("#level-group");

const symbols = {
  K: "♔", Q: "♕", R: "♖", B: "♗", N: "♘", P: "♙",
  k: "♚", q: "♛", r: "♜", b: "♝", n: "♞", p: "♟",
};

let game = null;
let mode = "local";
let selectedSquare = null;
let waiting = false;

async function api(path, payload) {
  const response = await fetch(path, {
    method: payload ? "POST" : "GET",
    headers: payload ? { "Content-Type": "application/json" } : {},
    body: payload ? JSON.stringify(payload) : undefined,
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "The request could not be completed.");
  return data;
}

function squareOrder() {
  const files = game.mode === "computer" && game.humanColor === "black"
    ? "hgfedcba" : "abcdefgh";
  const ranks = game.mode === "computer" && game.humanColor === "black"
    ? "12345678" : "87654321";
  return [...ranks].flatMap(rank => [...files].map(file => `${file}${rank}`));
}

function isUsersPiece(symbol) {
  if (!symbol) return false;
  if (game.mode === "local") return game.sideToMove === "white" ? symbol === symbol.toUpperCase() : symbol === symbol.toLowerCase();
  return game.humanColor === "white" ? symbol === symbol.toUpperCase() : symbol === symbol.toLowerCase();
}

function lastMoveSquares() {
  if (!game.lastMoveUci) return [];
  return [game.lastMoveUci.slice(0, 2), game.lastMoveUci.slice(2, 4)];
}

function renderBoard() {
  boardElement.replaceChildren();
  boardElement.setAttribute("aria-busy", String(waiting));
  const targets = game.legalMoves
    .filter(move => move.slice(0, 2) === selectedSquare)
    .map(move => move.slice(2, 4));
  const previous = lastMoveSquares();

  squareOrder().forEach((square, index) => {
    const rankIndex = Math.floor(index / 8);
    const fileIndex = index % 8;
    const rank = square[1];
    const file = square[0];
    const button = document.createElement("button");
    button.type = "button";
    button.className = `square ${(rankIndex + fileIndex) % 2 ? "dark" : "light"}`;
    button.dataset.square = square;
    button.setAttribute("role", "gridcell");
    button.setAttribute("aria-label", `${square}${game.pieces[square] ? ` ${game.pieces[square]}` : ""}`);
    if (selectedSquare === square) button.classList.add("selected");
    if (targets.includes(square)) button.classList.add("legal");
    if (previous.includes(square)) button.classList.add("last-move");

    const piece = game.pieces[square];
    if (piece) {
      const glyph = document.createElement("span");
      glyph.className = `piece ${piece === piece.toUpperCase() ? "white" : "black"}`;
      glyph.textContent = symbols[piece];
      button.append(glyph);
    }
    if (fileIndex === 0 || rankIndex === 7) {
      const coordinate = document.createElement("span");
      coordinate.className = "coordinate";
      coordinate.textContent = fileIndex === 0 ? rank : file;
      button.append(coordinate);
    }
    button.addEventListener("click", () => selectSquare(square));
    boardElement.append(button);
  });
}

function renderHistory() {
  moveListElement.replaceChildren();
  moveCountElement.textContent = `${game.history.length * 2 - (game.sideToMove === "black" ? 1 : 0)} moves`;
  if (!game.history.length) {
    const empty = document.createElement("li");
    empty.className = "empty-history";
    empty.textContent = "Moves will appear here";
    moveListElement.append(empty);
    return;
  }

  game.history.forEach((line, index) => {
    const row = document.createElement("li");
    row.className = "move-row";
    const number = document.createElement("span");
    number.className = "move-number";
    number.textContent = `${index + 1}.`;
    const [whiteMove, blackMove = ""] = line.replace(/^\d+\.\s*/, "").split(" ");
    const white = document.createElement("span");
    white.textContent = whiteMove;
    const black = document.createElement("span");
    black.textContent = blackMove;
    row.append(number, white, black);
    moveListElement.append(row);
  });
}

function render() {
  if (!game) return;
  statusElement.textContent = game.status;
  lastMoveElement.textContent = game.lastMove || "White begins";
  document.querySelector("#turn-pill").classList.toggle("is-over", game.gameOver);
  document.querySelector("#undo-move").disabled = waiting || !game.canUndo;
  renderBoard();
  renderHistory();
}

function selectSquare(square) {
  if (waiting || game.gameOver) return;
  if (mode === "computer" && game.sideToMove !== game.humanColor) return;

  const candidate = game.legalMoves.find(move =>
    move.slice(0, 2) === selectedSquare && move.slice(2, 4) === square
  );
  if (candidate) {
    submitMove(candidate);
    return;
  }

  if (isUsersPiece(game.pieces[square]) && game.legalMoves.some(move => move.slice(0, 2) === square)) {
    selectedSquare = square;
  } else {
    selectedSquare = null;
  }
  renderBoard();
}

async function submitMove(uci) {
  waiting = true;
  selectedSquare = null;
  noticeElement.textContent = "";
  document.querySelector("#undo-move").disabled = true;
  renderBoard();
  try {
    game = await api("/api/move", { move: uci });
  } catch (error) {
    noticeElement.textContent = error.message;
  } finally {
    waiting = false;
    render();
  }
}

document.querySelectorAll(".mode-button").forEach(button => {
  button.addEventListener("click", () => {
    mode = button.dataset.mode;
    document.querySelectorAll(".mode-button").forEach(option => {
      const active = option === button;
      option.classList.toggle("is-active", active);
      option.setAttribute("aria-pressed", String(active));
    });
    levelGroup.hidden = mode !== "computer";
  });
});

async function undoLastMove() {
  if (waiting || !game?.canUndo) return;
  const button = document.querySelector("#undo-move");
  button.disabled = true;
  waiting = true;
  selectedSquare = null;
  noticeElement.textContent = "";
  renderBoard();
  try {
    game = await api("/api/undo");
  } catch (error) {
    noticeElement.textContent = error.message;
  } finally {
    waiting = false;
    render();
  }
}

document.querySelector("#undo-move").addEventListener("click", undoLastMove);

document.addEventListener("keydown", event => {
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "z") {
    event.preventDefault();
    undoLastMove();
  }
});

document.querySelector("#new-game").addEventListener("click", async () => {
  const button = document.querySelector("#new-game");
  button.disabled = true;
  noticeElement.textContent = "";
  selectedSquare = null;
  waiting = true;
  if (game) renderBoard();
  try {
    game = await api("/api/new", {
      mode,
      color: colorSelect.value,
      depth: Number(depthSelect.value),
    });
  } catch (error) {
    noticeElement.textContent = error.message;
  } finally {
    waiting = false;
    button.disabled = false;
    render();
  }
});

api("/api/state")
  .then(data => {
    game = data;
    mode = data.mode;
    document.querySelectorAll(".mode-button").forEach(button => {
      const active = button.dataset.mode === mode;
      button.classList.toggle("is-active", active);
      button.setAttribute("aria-pressed", String(active));
    });
    colorSelect.value = data.humanColor;
    depthSelect.value = String(data.depth);
    levelGroup.hidden = mode !== "computer";
    render();
  })
  .catch(error => { noticeElement.textContent = error.message; });