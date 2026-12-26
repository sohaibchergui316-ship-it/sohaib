# chess_engine.py
# ======================================================
#  Chess Engine
#  Developed by Sohaib Chergui
# ======================================================
#
# Requirements:  pip install python-chess
# Run with:      python chess_engine.py

import re
import sys
import time
import random

BANNER = """\
======================================================
Chess Engine
Developed by Sohaib Chergui
======================================================"""

# Keep the module quiet when the web app imports its chess functions.
if __name__ == "__main__":
    print(BANNER)

try:
    import chess
except ImportError:
    if __name__ == "__main__":
        print("\n[!] The 'python-chess' library is not installed.")
        print("    Please run:  pip install python-chess")
        sys.exit(1)
    raise


# ======================================================================
# 1. CONSTANTS: piece values, piece-square tables, display symbols
# ======================================================================

# Material weights required by the assignment (centipawns).
PIECE_VALUES = {
    chess.PAWN: 100,
    chess.KNIGHT: 300,
    chess.BISHOP: 310,
    chess.ROOK: 500,
    chess.QUEEN: 900,
    chess.KING: 20000,
}

MATE_SCORE = 1_000_000  # far bigger than any material/positional sum

# Piece-Square Tables (PST).
# Each table is an 8x8 matrix written from WHITE's point of view:
# row 0 is rank 8 (far side), row 7 is rank 1 (White's home rank).
# Positive numbers reward a piece for standing on that square.
# Idea adapted from the "Simplified Evaluation Function" on the Chess Programming Wiki.
PAWN_PST = [
    [0,   0,   0,   0,   0,   0,   0,   0],
    [50,  50,  50,  50,  50,  50,  50,  50],   # about to promote -> big bonus
    [10,  10,  20,  30,  30,  20,  10,  10],
    [5,   5,   10,  25,  25,  10,  5,   5],    # reward central pawns
    [0,   0,   0,   20,  20,  0,   0,   0],
    [5,  -5,  -10,  0,   0,  -10, -5,   5],
    [5,   10,  10, -20, -20,  10,  10,  5],    # punish blocked d/e pawns at home
    [0,   0,   0,   0,   0,   0,   0,   0],
]

KNIGHT_PST = [
    [-50, -40, -30, -30, -30, -30, -40, -50],  # knights on the rim are dim
    [-40, -20,  0,   0,   0,   0,  -20, -40],
    [-30,  0,   10,  15,  15,  10,  0,  -30],
    [-30,  5,   15,  20,  20,  15,  5,  -30],  # centre = best
    [-30,  0,   15,  20,  20,  15,  0,  -30],
    [-30,  5,   10,  15,  15,  10,  5,  -30],
    [-40, -20,  0,   5,   5,   0,  -20, -40],
    [-50, -40, -30, -30, -30, -30, -40, -50],
]

BISHOP_PST = [
    [-20, -10, -10, -10, -10, -10, -10, -20],
    [-10,  0,   0,   0,   0,   0,   0,  -10],
    [-10,  0,   5,   10,  10,  5,   0,  -10],
    [-10,  5,   5,   10,  10,  5,   5,  -10],
    [-10,  0,   10,  10,  10,  10,  0,  -10],
    [-10,  10,  10,  10,  10,  10,  10, -10],
    [-10,  5,   0,   0,   0,   0,   5,  -10],
    [-20, -10, -10, -10, -10, -10, -10, -20],
]

ROOK_PST = [
    [0,   0,   0,   0,   0,   0,   0,   0],
    [5,   10,  10,  10,  10,  10,  10,  5],    # rooks love the 7th rank
    [-5,  0,   0,   0,   0,   0,   0,  -5],
    [-5,  0,   0,   0,   0,   0,   0,  -5],
    [-5,  0,   0,   0,   0,   0,   0,  -5],
    [-5,  0,   0,   0,   0,   0,   0,  -5],
    [-5,  0,   0,   0,   0,   0,   0,  -5],
    [0,   0,   0,   5,   5,   0,   0,   0],
]

QUEEN_PST = [
    [-20, -10, -10, -5,  -5,  -10, -10, -20],
    [-10,  0,   0,   0,   0,   0,   0,  -10],
    [-10,  0,   5,   5,   5,   5,   0,  -10],
    [-5,   0,   5,   5,   5,   5,   0,  -5],
    [0,    0,   5,   5,   5,   5,   0,  -5],
    [-10,  5,   5,   5,   5,   5,   0,  -10],
    [-10,  0,   5,   0,   0,   0,   0,  -10],
    [-20, -10, -10, -5,  -5,  -10, -10, -20],
]

KING_PST = [
    [-30, -40, -40, -50, -50, -40, -40, -30],  # middle-game king: stay hidden!
    [-30, -40, -40, -50, -50, -40, -40, -30],
    [-30, -40, -40, -50, -50, -40, -40, -30],
    [-30, -40, -40, -50, -50, -40, -40, -30],
    [-20, -30, -30, -40, -40, -30, -30, -20],
    [-10, -20, -20, -20, -20, -20, -20, -10],
    [20,   20,  0,   0,   0,   0,   20,  20],
    [20,   30,  10,  0,   0,   10,  30,  20],  # castled positions get a bonus
]

PST = {
    chess.PAWN: PAWN_PST,
    chess.KNIGHT: KNIGHT_PST,
    chess.BISHOP: BISHOP_PST,
    chess.ROOK: ROOK_PST,
    chess.QUEEN: QUEEN_PST,
    chess.KING: KING_PST,
}

# Unicode glyphs (uppercase letter = White, lowercase = Black in python-chess)
UNICODE_PIECES = {
    "K": "♔", "Q": "♕", "R": "♖", "B": "♗", "N": "♘", "P": "♙",
    "k": "♚", "q": "♛", "r": "♜", "b": "♝", "n": "♞", "p": "♟",
}


# ======================================================================
# 2. BOARD DISPLAY
# ======================================================================

def render_board(board, flip=False):
    """Print the board with rank numbers (1-8) and file letters (a-h).

    White is at the bottom by default. If `flip` is True (e.g. the human
    plays Black against the computer) the board is rotated so the human's pieces
    are always nearest to them.
    """
    ranks = range(0, 8) if flip else range(7, -1, -1)
    files = range(7, -1, -1) if flip else range(0, 8)
    file_labels = "   " + " ".join(chess.FILE_NAMES[f] for f in files)

    print()
    print(file_labels)
    print("  +" + "-" * 17 + "+")
    for r in ranks:
        row = []
        for f in files:
            piece = board.piece_at(chess.square(f, r))
            row.append(UNICODE_PIECES[piece.symbol()] if piece else "·")
        print(f"{r + 1} | " + " ".join(row) + f" | {r + 1}")
    print("  +" + "-" * 17 + "+")
    print(file_labels)
    print()


# ======================================================================
# 3. EVALUATION FUNCTION
# ======================================================================

def evaluate_board(board):
    """Static evaluation of a position, in centipawns, from WHITE's view.

    Positive  -> White is better.   Negative -> Black is better.

    Score = material + piece-square bonus for every piece on the board.
    Black's tables are the same as White's, just flipped vertically, so the
    row index is mirrored for Black pieces.
    """
    score = 0
    for square, piece in board.piece_map().items():
        rank = chess.square_rank(square)
        file = chess.square_file(square)
        value = PIECE_VALUES[piece.piece_type]

        if piece.color == chess.WHITE:
            # Table row 0 = rank 8, so White uses (7 - rank)
            score += value + PST[piece.piece_type][7 - rank][file]
        else:
            # Black looks at the board from the other side -> use rank directly
            score -= value + PST[piece.piece_type][rank][file]
    return score


def describe_eval(score):
    """Turn a centipawn score into a friendly sentence."""
    pawns = score / 100
    if abs(pawns) < 0.3:
        verdict = "the position is roughly equal"
    elif abs(pawns) < 1.5:
        verdict = f"{'White' if pawns > 0 else 'Black'} is slightly better"
    elif abs(pawns) < 4:
        verdict = f"{'White' if pawns > 0 else 'Black'} is clearly better"
    else:
        verdict = f"{'White' if pawns > 0 else 'Black'} is winning"
    return f"{pawns:+.2f} pawns ({verdict})"


# ======================================================================
# 4. CHESS ENGINE: MINIMAX WITH ALPHA-BETA PRUNING
# ======================================================================

def move_order_key(board, move):
    """Heuristic used to sort moves before searching them.

    Alpha-beta pruning works MUCH better when strong moves are searched
    first, so we try captures (MVV-LVA: Most Valuable Victim, Least Valuable
    Attacker) and promotions before quiet moves.
    """
    score = 0
    if board.is_capture(move):
        victim = board.piece_at(move.to_square)
        # En passant: the victim square is empty, but it is still a pawn
        victim_value = PIECE_VALUES[victim.piece_type] if victim else PIECE_VALUES[chess.PAWN]
        attacker_value = PIECE_VALUES[board.piece_type_at(move.from_square)]
        score += 10 * victim_value - attacker_value
    if move.promotion:
        score += PIECE_VALUES[move.promotion]
    return score


def ordered_moves(board):
    moves = list(board.legal_moves)
    moves.sort(key=lambda m: move_order_key(board, m), reverse=True)
    return moves


def minimax(board, depth, alpha, beta, maximizing, ply, stats):
    """Recursive minimax search with alpha-beta pruning.

    maximizing = True  -> White to move (wants the highest score)
    maximizing = False -> Black to move (wants the lowest score)
    alpha = best score the maximizer can already guarantee
    beta  = best score the minimizer can already guarantee
    When beta <= alpha the opponent would never allow this line, so we
    "prune" (skip) the remaining moves. Same result, far fewer nodes.
    """
    stats["nodes"] += 1

    if board.is_insufficient_material():
        return 0

    # Leaf node: stop recursing and use the static evaluation.
    # We still spot checkmates here, otherwise the bot would miss a mate
    # that lands exactly on the last searched ply. (Stalemate at the leaf
    # is ignored to keep the search fast - a known simplification.)
    if depth == 0:
        if board.is_check() and not any(board.legal_moves):
            return -(MATE_SCORE - ply) if maximizing else (MATE_SCORE - ply)
        return evaluate_board(board)

    moves = ordered_moves(board)

    # No legal moves: it's either checkmate or stalemate.
    if not moves:
        if board.is_check():
            # Side to move is mated. Subtracting `ply` makes the bot prefer
            # faster mates and delay getting mated.
            return -(MATE_SCORE - ply) if maximizing else (MATE_SCORE - ply)
        return 0  # stalemate = draw

    if maximizing:
        best = -float("inf")
        for move in moves:
            board.push(move)
            value = minimax(board, depth - 1, alpha, beta, False, ply + 1, stats)
            board.pop()
            best = max(best, value)
            alpha = max(alpha, best)
            if beta <= alpha:
                break  # beta cut-off
        return best
    else:
        best = float("inf")
        for move in moves:
            board.push(move)
            value = minimax(board, depth - 1, alpha, beta, True, ply + 1, stats)
            board.pop()
            best = min(best, value)
            beta = min(beta, best)
            if beta <= alpha:
                break  # alpha cut-off
        return best


def find_best_move(board, depth):
    """Root of the search: try every legal move and keep the best one."""
    stats = {"nodes": 0}
    start = time.time()

    maximizing = board.turn == chess.WHITE
    best_move = None
    best_score = -float("inf") if maximizing else float("inf")
    alpha, beta = -float("inf"), float("inf")

    # Shuffle first, then do a stable sort by move quality. That way equally
    # good moves are picked randomly and the bot doesn't play identically
    # every game.
    moves = list(board.legal_moves)
    random.shuffle(moves)
    moves.sort(key=lambda m: move_order_key(board, m), reverse=True)

    for move in moves:
        board.push(move)
        score = minimax(board, depth - 1, alpha, beta, not maximizing, 1, stats)
        board.pop()

        if maximizing and score > best_score:
            best_score, best_move = score, move
            alpha = max(alpha, score)
        elif not maximizing and score < best_score:
            best_score, best_move = score, move
            beta = min(beta, score)

    elapsed = time.time() - start
    print(f"[Engine] Evaluated {stats['nodes']:,} nodes in {elapsed:.2f} seconds")
    return best_move, best_score


# ======================================================================
# 5. INPUT HANDLING AND MOVE VALIDATION
# ======================================================================

UCI_PATTERN = re.compile(r"^[a-h][1-8][a-h][1-8][qrbn]?$")


def safe_input(prompt):
    """input() wrapper so Ctrl+C / Ctrl+D never crash the program."""
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return "quit"


def parse_move(board, text):
    """Convert user text into a legal chess.Move.

    Accepts:
      - coordinate notation:  e2e4, g1f3, e7e8q (promotion)
      - standard algebraic:   e4, Nf3, exd5, O-O, e8=Q
    Returns (move, message). `move` is None if the input was not usable,
    and `message` explains why in a friendly way.

    Legality itself is NOT checked by hand: python-chess already knows
    every rule (pins, castling rights, en passant...). We only ask it
    whether the move is in board.legal_moves.
    """
    raw = text.strip()
    compact = raw.replace(" ", "")

    # --- Attempt 1: coordinate notation (e2e4) ---
    uci = compact.lower().replace("-", "")
    if UCI_PATTERN.match(uci):
        move = chess.Move.from_uci(uci)
        if move in board.legal_moves:
            return move, None
        # Forgot the promotion letter? Default to a queen, like most GUIs do.
        if len(uci) == 4:
            promo_move = chess.Move.from_uci(uci + "q")
            if promo_move in board.legal_moves:
                return promo_move, "(Pawn promotion: auto-promoted to a Queen)"
        return None, (f"Hmm, '{raw}' is not a legal move right now. "
                      "Maybe a piece is in the way, or your king would be in check? "
                      "Type 'moves' to see every legal move.")

    # --- Attempt 2: standard algebraic notation (Nf3, e4, O-O) ---
    san = compact.replace("0-0-0", "O-O-O").replace("0-0", "O-O")
    candidates = [san]
    if san and san[0] in "nrqk":          # allow lowercase piece letters, e.g. 'nf3'
        candidates.append(san[0].upper() + san[1:])
    for candidate in candidates:
        try:
            return board.parse_san(candidate), None
        except ValueError:
            continue

    return None, (f"Sorry, I couldn't understand '{raw}'. "
                  "Try something like e2e4, e4, Nf3 or O-O. Type 'help' for tips.")


def format_history(board):
    """Rebuild the move list in standard notation (1. e4 e5 2. Nf3 ...)."""
    replay = chess.Board()
    parts = []
    for i, move in enumerate(board.move_stack):
        san = replay.san(move)
        if i % 2 == 0:
            parts.append(f"{i // 2 + 1}. {san}")
        else:
            parts[-1] += f" {san}"
        replay.push(move)
    return parts


def legal_moves_san(board):
    return sorted(board.san(m) for m in board.legal_moves)


def print_help():
    print("""
  Available commands
  ------------------
  e2e4 / e4 / Nf3 / O-O   Make a move (coordinate or standard notation)
  e7e8q                   Promote a pawn (queen is the default if you omit it)
  moves                   List all legal moves in the current position
  board                   Redraw the board
  eval                    Show the static evaluation of the position
  history                 Show the move history
  help                    Show this help message
  quit / exit             Leave this game and return to the main menu
""")


# ======================================================================
# 6. GAME LOOP
# ======================================================================

def announce_result(board):
    """Print the end-of-game message. Returns True if the game is over."""
    outcome = board.outcome(claim_draw=True)
    if outcome is None:
        return False

    print("=" * 54)
    term = outcome.termination
    if term == chess.Termination.CHECKMATE:
        winner = "White" if outcome.winner == chess.WHITE else "Black"
        print(f"  CHECKMATE! {winner} wins the game.")
    elif term == chess.Termination.STALEMATE:
        print("  STALEMATE! The game is a draw.")
    elif term == chess.Termination.INSUFFICIENT_MATERIAL:
        print("  DRAW: neither side has enough material to checkmate.")
    elif term in (chess.Termination.FIFTY_MOVES, chess.Termination.SEVENTYFIVE_MOVES):
        print("  DRAW: fifty-move rule.")
    elif term in (chess.Termination.THREEFOLD_REPETITION, chess.Termination.FIVEFOLD_REPETITION):
        print("  DRAW: position repeated three times.")
    else:
        print("  The game is drawn.")
    print("=" * 54)
    return True


def play_game(vs_computer, human_color=chess.WHITE, depth=3):
    """Main loop for one game. Returns when the game ends or the user quits."""
    board = chess.Board()
    flip = vs_computer and human_color == chess.BLACK
    last_move_text = None

    print("\nNew game started! Type 'help' to see the commands.")

    while True:
        render_board(board, flip)
        if last_move_text:
            print(f"Last move: {last_move_text}")
        if board.is_check() and not board.is_game_over():
            print("*** CHECK! ***")

        if announce_result(board):
            safe_input("\nPress Enter to return to the main menu...")
            return

        side = "White" if board.turn == chess.WHITE else "Black"

        # ---------------- Computer turn ----------------
        if vs_computer and board.turn != human_color:
            print(f"[Computer] ({side}) is thinking...")
            move, _ = find_best_move(board, depth)
            san = board.san(move)  # must be computed BEFORE pushing the move
            board.push(move)
            last_move_text = f"{side} (Computer) played {san}"
            continue

        # ---------------- Human turn ----------------
        text = safe_input(f"{side} to move > ")
        command = text.lower()

        if command == "":
            continue
        elif command in ("quit", "exit"):
            print("Leaving the game... returning to the main menu.")
            return
        elif command == "help":
            print_help()
        elif command == "board":
            continue  # the loop redraws the board anyway
        elif command == "history":
            lines = format_history(board)
            print("\nMove history:" if lines else "\nNo moves have been played yet.")
            for line in lines:
                print("  " + line)
            print()
            safe_input("Press Enter to continue...")
        elif command == "eval":
            print(f"\nStatic evaluation: {describe_eval(evaluate_board(board))}")
            print("(Positive = good for White, negative = good for Black)\n")
            safe_input("Press Enter to continue...")
        elif command == "moves":
            print("\nLegal moves: " + ", ".join(legal_moves_san(board)) + "\n")
            safe_input("Press Enter to continue...")
        else:
            move, message = parse_move(board, text)
            if move is None:
                print(f"\n[!] {message}")
                safe_input("Press Enter to try again...")
                continue
            if message:
                print(message)
            san = board.san(move)  # SAN must be generated before push()
            board.push(move)
            last_move_text = f"{side} played {san}"


# ======================================================================
# 7. MENUS
# ======================================================================

def ask_choice(prompt, valid):
    """Keep asking until the user enters one of the valid options."""
    while True:
        answer = safe_input(prompt).lower()
        if answer in valid:
            return answer
        if answer in ("quit", "exit") and "q" in valid:
            return "q"
        print(f"  Please choose one of: {', '.join(sorted(valid))}")


def setup_computer_game():
    print("\nChoose your colour:")
    print("  1. White")
    print("  2. Black")
    print("  3. Random")
    choice = ask_choice("Colour (1-3): ", {"1", "2", "3"})
    if choice == "3":
        choice = random.choice(["1", "2"])
    human_color = chess.WHITE if choice == "1" else chess.BLACK

    print("\nChoose the computer search depth:")
    print("  2. Easy   (fast)")
    print("  3. Normal (slower, stronger)")
    depth = int(ask_choice("Depth (2-3): ", {"2", "3"}))

    colour_name = "White" if human_color == chess.WHITE else "Black"
    print(f"\nYou play {colour_name}. The computer searches {depth} plies deep.")
    play_game(vs_computer=True, human_color=human_color, depth=depth)


def main_menu():
    while True:
        print("\n" + "-" * 38)
        print("               MAIN MENU")
        print("-" * 38)
        print("  1. Player vs Player (Local)")
        print("  2. Player vs Computer")
        print("  3. Exit")
        choice = ask_choice("Select an option (1-3): ", {"1", "2", "3"})

        if choice == "1":
            play_game(vs_computer=False)
        elif choice == "2":
            setup_computer_game()
        else:
            print("\nThanks for playing! - Sohaib Chergui")
            return


if __name__ == "__main__":
    try:
        main_menu()
    except Exception as error:  # last safety net: never show a raw traceback
        print(f"\n[!] Unexpected error: {error}")
        print("    Please restart the program.")