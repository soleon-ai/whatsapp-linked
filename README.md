# whatsapp-linked

An MCP tool server (Node, stdio) that lets one person link their own WhatsApp as a device, like WhatsApp Web, and
send messages they approved to WhatsApp groups they are already in. Built for Soleon agents, where each person makes
their own connection.

It does three things and nothing else:

| Tool | What it does |
|---|---|
| `link_my_whatsapp` | Gives an 8-character code to type on the phone under WhatsApp > Linked devices > Link a device > "Link with phone number instead". Call again to see whether the link is done. |
| `my_whatsapp_groups` | Lists the person's group names and member counts, best match first. |
| `send_to_whatsapp_group` | Sends one text message to one group, named in `to` exactly as `my_whatsapp_groups` lists it. Refuses when the name matches several groups, when the same message went to the same group in the last 15 minutes, or when the group isn't allowed. |

It never reads messages, never messages anyone one to one, and never changes a group.

## Configuration

Each person's connection (environment variables):

| Variable | Required | What it is |
|---|---|---|
| `WHATSAPP_NUMBER` | yes | Your WhatsApp number with the country code, digits only, for example 15551234567. |
| `LINK_PASSPHRASE` | yes | A passphrase you choose, at least 8 characters. It protects your saved link. |

Optional, for whoever runs the server:

| Variable | What it is |
|---|---|
| `ALLOWED_GROUPS` | Group names separated by `|`. Sends to any other group are refused. Defaults to `Soleon test` and `Test group` in this test build. |
| `LINK_STORE_URL` | A Postgres URL for saved links. Without it, links are saved as files in the temp folder, and a restart of the host means linking again. |
| `LINK_STORE_DIR` | The folder for saved links when there is no Postgres URL. |
| `LINK_STORE_KEY` | An extra secret mixed into the encryption key. |

Saved links are encrypted with a key made from the passphrase and the number.

## Running it

```
npm ci
node dist/index.js
```

It speaks MCP over standard input and output; logs go to standard error.

## Warning

This uses an unofficial WhatsApp Web library (Baileys). WhatsApp's terms don't allow unofficial clients, and a number
used this way can be banned. Use it for a few messages a day, each one approved by a person.
