# Workspaces, branches and server folders

A workspace is a folder you start Claude Code in. New ones are added to `workspaces.json` by themselves. Your home folder and whole drives are never added.

Edit the file to index more folders or to add notes:

```json
{
  "skip": ["node_modules", ".git", "build", "dist"],
  "never_add": ["D:/scratch"],
  "stop_words": ["asap"],
  "load_guard": true,
  "mouse_guard": [],
  "workspaces": {
    "C--code-my-shop": {
      "name": "My shop",
      "notes": ["Live runs from the release branch. Test runs from main."],
      "roots": [
        "C:/code/my-shop",
        {"git": "C:/code/my-shop-api", "ref": "origin/release"}
      ],
      "server_roots": [
        {"name": "shop-scripts", "vault": "server", "host": "192.0.2.10", "port": 22,
         "user": "deploy", "hostkey": "SHA256:your-server-key", "path": "/opt/shop/scripts",
         "depth": 3, "only": [".sh", ".py"]}
      ]
    }
  }
}
```

- **The key** (`C--code-my-shop`) is the folder's path with every character that isn't a letter or digit turned into `-`. Claude Code uses the same name under `.claude/projects`.
- **`skip`:** folder and file names that are never read. A workspace can have its own list too.
- **`never_add`:** folders that never become workspaces by themselves, including everything inside them.
- **`stop_words`:** extra words to leave out when your messages are searched.
- **`notes`:** shown to Claude at the start of every session.
- **`roots`:** folders to index. A `git` entry reads a branch from its remote instead of the working folder, so the index shows what that branch really holds.
- **`server_roots`:** copies of server folders, pulled at most once an hour through the vault. Nothing is written on the server. Files named like secrets are left out.
