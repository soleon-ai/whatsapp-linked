# whatsapp-linked

An MCP tool server (Node, stdio) that lets one person link their own WhatsApp as a device, like WhatsApp Web, and
send messages they approved to WhatsApp groups they are already in. Built for Soleon agents, where each person makes
their own connection.

Each person keeps their own list of **approved chats**. The agent only ever sees and sends to chats on that list:
it never lists the person's other chats, never reads messages, never messages anyone one to one, never shows members
or phone numbers, and never changes a group.

| Tool | What it does |
|---|---|
| `link_my_whatsapp` | Gives an 8-character code to type on the phone under WhatsApp > Linked devices > Link a device > "Link with phone number instead". Call again to see whether the link is done. |
| `approve_whatsapp_chat` | Adds one group chat to the person's approved list, by its exact name (case, emoji and punctuation don't matter). Nothing is suggested when the name doesn't match, so other chats stay unseen. |
| `my_approved_chats` | Lists the person's approved chats, optionally filtered by part of the name. |
| `remove_approved_chat` | Takes one chat off the approved list (argument `channel`). |
| `send_to_whatsapp_group` | Sends one text message to one approved chat, named in `to`. Refuses chats not on the list, and the same message to the same chat within 15 minutes unless `send_again`. |
| `unlink_my_whatsapp` | Logs this device out of the person's WhatsApp and deletes the saved link and approved chats. |
| `link_status` | Diagnosis: whether it's linked, the pairing state and recent connection events. |

People can also unlink from the phone (WhatsApp > Settings > Linked devices > the device > Log out); the saved link is
deleted the next time it's used.

## Configuration

Each person's connection (environment variables):

| Variable | Required | What it is |
|---|---|---|
| `WHATSAPP_NUMBER` | yes | Your WhatsApp number with the country code, digits only, for example 15551234567. |
| `LINK_PASSPHRASE` | yes | A passphrase you choose, at least 8 characters. It protects your saved link. |

Optional, for whoever runs the server:

| Variable | What it is |
|---|---|
| `CHAT_NAME_PATTERN` | A regular expression (case-insensitive) a chat's name must match to be approved or sent to, so one city's agent can't use another city's chats (e.g. `new york|nyc`). Test build default: only `soleon test` and `test group`. |
| `LINK_STORE_URL` | A Postgres URL for saved links. Without it, links are saved as files in the temp folder, and a restart of the host means linking again. |
| `LINK_STORE_DIR` | The folder for saved links when there is no Postgres URL. |
| `LINK_STORE_KEY` | An extra secret mixed into the encryption key. |

Saved links and approved-chat lists are encrypted with a key made from the passphrase and the number.

## Running it

```
npm ci
node dist/index.js
```

It speaks MCP over standard input and output; logs go to standard error.

## Warning

This uses an unofficial WhatsApp Web library (Baileys). WhatsApp's terms don't allow unofficial clients, and a number
used this way can be banned. Use it for a few messages a day, each one approved by a person.
