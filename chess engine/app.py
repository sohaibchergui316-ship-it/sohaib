import os
from contextlib import redirect_stdout
from io import StringIO

from flask import Flask, jsonify, render_template, request, session

import chess
import chess_engine


app = Flask(__name__, static_folder="public/static")
secret_key = os.environ.get("SECRET_KEY")
if not secret_key and os.environ.get("VERCEL"):
    raise RuntimeError("Set the SECRET_KEY environment variable in Vercel.")
app.secret_key = secret_key or "local-development-key-change-me"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


def current_board():
    board = chess.Board()
    for move in session.get("moves", []):
        board.push_uci(move)
    return board


def save_board(board):
    session["moves"] = [move.uci() for move in board.move_stack]


def computer_move(board):
    with redirect_stdout(StringIO()):
        move, _ = chess_engine.find_best_move(board, session.get("depth", 2))
    san = board.san(move)
    board.push(move)
    session["last_move"] = f"Computer played {san}"


def can_undo(board):
    """True when a takeback would restore the player's previous turn."""
    if not board.move_stack:
        return False
    if session.get("mode", "local") != "computer":
        return True
    human = session.get("human_color", chess.WHITE)
    # In computer games the engine may open for White. Only allow undo
    # after the human has actually moved at least once.
    if human == chess.WHITE:
        return True
    return len(board.move_stack) >= 2


def undo_ply_count(board):
    if session.get("mode", "local") != "computer":
        return 1
    human = session.get("human_color", chess.WHITE)
    last_was_white = len(board.move_stack) % 2 == 1
    last_was_human = last_was_white == (human == chess.WHITE)
    return 1 if last_was_human else 2


def remember_last_move(board):
    if not board.move_stack:
        session["last_move"] = None
        return
    last = board.pop()
    side = "White" if board.turn == chess.WHITE else "Black"
    session["last_move"] = f"{side} played {board.san(last)}"
    board.push(last)


def game_state(board):
    outcome = board.outcome(claim_draw=True)
    if outcome:
        if outcome.termination == chess.Termination.CHECKMATE:
            winner = "White" if outcome.winner == chess.WHITE else "Black"
            status = f"Checkmate. {winner} wins."
        else:
            reason = outcome.termination.name.replace("_", " ").title()
            status = f"Draw by {reason.lower()}."
    else:
        side = "White" if board.turn == chess.WHITE else "Black"
        status = f"{side} to move"
        if board.is_check():
            status += " · Check"
        if session.get("mode") == "computer" and board.turn != session.get("human_color"):
            status = "Computer to move"

    return {
        "pieces": {chess.square_name(square): piece.symbol()
                   for square, piece in board.piece_map().items()},
        "sideToMove": "white" if board.turn == chess.WHITE else "black",
        "mode": session.get("mode", "local"),
        "humanColor": "white" if session.get("human_color", chess.WHITE) == chess.WHITE else "black",
        "depth": session.get("depth", 2),
        "check": board.is_check(),
        "gameOver": outcome is not None,
        "status": status,
        "lastMove": session.get("last_move"),
        "lastMoveUci": board.peek().uci() if board.move_stack else None,
        "legalMoves": [move.uci() for move in board.legal_moves],
        "history": chess_engine.format_history(board),
        "canUndo": can_undo(board),
    }


@app.get("/")
def home():
    return render_template("index.html")


@app.get("/api/state")
def state():
    session.setdefault("moves", [])
    session.setdefault("mode", "local")
    session.setdefault("human_color", chess.WHITE)
    session.setdefault("depth", 2)
    return jsonify(game_state(current_board()))


@app.post("/api/new")
def new_game():
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "local")
    if mode not in ("local", "computer"):
        return jsonify(error="Choose a valid game mode."), 400

    color = data.get("color", "white")
    if color == "random":
        import random
        color = random.choice(("white", "black"))
    if color not in ("white", "black"):
        return jsonify(error="Choose White or Black."), 400

    try:
        depth = int(data.get("depth", 2))
    except (TypeError, ValueError):
        return jsonify(error="Choose a valid computer level."), 400
    if depth not in (2, 3):
        return jsonify(error="Computer level must be 2 or 3."), 400

    session["moves"] = []
    session["mode"] = mode
    session["human_color"] = chess.WHITE if color == "white" else chess.BLACK
    session["depth"] = depth
    session["last_move"] = None
    board = chess.Board()

    if mode == "computer" and session["human_color"] == chess.BLACK:
        computer_move(board)
        save_board(board)

    return jsonify(game_state(board))


@app.post("/api/move")
def make_move():
    board = current_board()
    if board.is_game_over(claim_draw=True):
        return jsonify(error="This game is already over."), 400

    mode = session.get("mode", "local")
    human_color = session.get("human_color", chess.WHITE)
    if mode == "computer" and board.turn != human_color:
        return jsonify(error="Wait for your turn."), 400

    data = request.get_json(silent=True) or {}
    uci = data.get("move", "")
    legal_moves = {move.uci(): move for move in board.legal_moves}
    move = legal_moves.get(uci)
    if move is None:
        return jsonify(error="That move is not legal."), 400

    side = "White" if board.turn == chess.WHITE else "Black"
    san = board.san(move)
    board.push(move)
    session["last_move"] = f"{side} played {san}"

    if mode == "computer" and not board.is_game_over(claim_draw=True):
        computer_move(board)

    save_board(board)
    return jsonify(game_state(board))


@app.post("/api/undo")
def undo_move():
    board = current_board()
    if not can_undo(board):
        return jsonify(error="There is nothing to take back."), 400

    for _ in range(undo_ply_count(board)):
        board.pop()

    remember_last_move(board)
    save_board(board)
    return jsonify(game_state(board))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)