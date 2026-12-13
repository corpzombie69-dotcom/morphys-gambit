# Morphy's Gambit

A chess game against an opponent modeled on Paul Morphy's attacking style, with saved games, a move analyzer and a rough rating estimate. Runs as a static website on GitHub Pages, with sign-in and saved games handled by Firebase.

## Files

- `index.html`: the whole game.
- `firebase-config.js`: the connection values for the Firebase project. Fill these in before sign-in works.
- `firestore.rules`: the database security rules. Paste these into Firebase (Firestore Database > Rules) and publish them.

## How saving works

- Signed in: games are stored in Firestore under `users/<the person's id>/games`, and the game in progress under `users/<id>/state/current`. The security rules let each person read and write only their own.
- Not signed in: games are stored in the browser only.
- Games played before signing in are moved to the account at the next sign-in.

## Sign-in

Email link sign-in (no passwords). In Firebase: Authentication > Sign-in method > Email/Password, with "Email link (passwordless sign-in)" turned on, and the GitHub Pages address added under Authentication > Settings > Authorized domains.

## Chat

The Chat tab (code in `chat.js`) has three parts:

- **Group:** one chat everyone in it can read, stored as plain text.
- **Private:** one-on-one chats. Each person sets a passphrase once. Messages are locked (encrypted) on the sender's device with the browser's built-in Web Crypto (ECDH P-256 key pairs, AES-GCM, passphrase stretched with PBKDF2), so the database only holds scrambled text. A lost passphrase can't be recovered; the person starts over and their old private messages stay locked.
- **People:** who's in, your display name, and the sound setting. Admins also see the invite code and Remove buttons.

Joining needs the invite code. Admins are the two emails listed in `firestore.rules` (`isAdmin`) and at the top of `chat.js` (`ADMINS`). Change both if that ever changes. Removing someone deletes their membership and blocks them from rejoining until an admin lets them back in.

Alerts only work while the site is open: a red dot on the Chat tab and an optional sound. They never show what a message says. Notifications with the site closed would need Firebase's pay-as-you-go plan.

The rules in `firestore.rules` must be pasted into Firebase console > Firestore Database > Rules and published, or the chat won't open.

## Study shelf

In My games. Holds three of Morphy's games from the start, plus any game you add: paste a game's PGN text (from Lichess, Chess.com and the like) or play the moves in on the board. Each game has a title, players, where and when, a result and notes. Study games open in the same review screen (arrows, move list, analyzer, "Play on from here") and are never counted in your record or rating. Stored per account under `users/<id>/study`. Games that start from a set-up position (a FEN) can't be read.

The chat's passphrase maker draws 10 moves at random (with the browser's secure randomizer) from the 108 different moves in those three games, or lets the person pick moves by hand.



- Chess rules, engine and analyzer written for this project.
- Fonts: IM Fell English and Cormorant Garamond, from Google Fonts.
- Firebase JavaScript SDK, loaded from Google's servers.
- App icon: drawn in code for this project. The knight shape is the ♞ character from the DejaVu Sans font (free licence, dejavu-fonts.github.io).
- Board pieces: the chess characters from the player's own system fonts (DejaVu Sans or Segoe UI Symbol), drawn as small pictures.
- Game scores on the study shelf: Paulsen vs. Morphy (New York, 1857) and Bird vs. Morphy (London, 1858) as given at linuxinterflorence.blogspot.com ("Eternal sunshine of the spotless mind", Aug 2015, and "Power of art", Jun 2018). The Opera Game (Paris, 1858) is the standard published score. All three were checked move by move against the app's own rules engine.
- Passphrases and private chats use the browser's built-in Web Crypto.
