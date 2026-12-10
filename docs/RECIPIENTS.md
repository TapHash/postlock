# Desktop keys and saved recipients

Postlock keeps your private identity separate from the public keys you save for people you
send files to.

## Saved recipient address book

Open the desktop app and choose **Manage saved recipients**. A saved contact consists of a
local name and one Postlock public key (`plk1…`). The address book is stored under the
Postlock per-user configuration directory, in its `recipients` subdirectory.

The address book contains **public keys only**. It does not contain your private identity,
any recipient's private key, or any passphrase. Removing a contact only removes the local
address-book entry; it does not affect files already locked to that public key.

For each recipient, Postlock displays a SHA-256 fingerprint of the canonical public-key text.
Compare the complete fingerprint with the recipient over a separate trusted channel before
sending sensitive files. A fingerprint helps detect key substitution, but it is not itself a
digital signature and does not prove a person's identity.

### Import and export

**Export recipient address book** creates a versioned JSON file. It can be moved to another
computer and imported there. It contains the saved names and public keys only.

**Import recipients from a file** accepts either that JSON format or a plain-text list. In a
plain-text file, put one public key on each line. You can optionally prefix a key with a name
and a colon. Blank lines and lines beginning with `#` are ignored:

```text
# Postlock recipients
Alice: plk1…
Finance team: plk1…
plk1…
```

A key without a name receives a label such as `Imported recipient 3`; you can rename it later.
Imports validate every key, skip contacts already saved, and never replace an existing contact
or change its saved name. The address book accepts up to 256 contacts.

The JSON export uses this shape:

```json
{
  "format": "postlock-recipient-address-book",
  "version": 1,
  "recipients": [
    {
      "name": "Alice",
      "public_key": "plk1…"
    }
  ]
}
```

An exported address book is convenient, but it is not secret. Protect its integrity: someone
who can change a public key in the file could redirect future encryption to a different key.
Verify fingerprints after importing, before using a contact for sensitive files.

## Your private Postlock key

Choose **Manage my keys → Back up my private key** to save your own key. This is a different
file from the recipient address book: the private-key backup remains encrypted with your key
passphrase. Store it separately from your computer and never send it to a recipient.

To restore a key on a computer that has no Postlock key yet, choose **Manage my keys → Import a
key file**. A key file protected by a passphrase remains protected by that passphrase when
imported. An unprotected key file must be protected with a new passphrase during import.
Postlock refuses to overwrite an existing local key or backup file.

Losing your private key or its passphrase means files locked to that key cannot be recovered.
