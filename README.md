# Claude Halo plugins

The official registry of [Claude Halo](https://github.com/Zeldown/claude-halo) plugins. Halo reads it once a day and lists its plugins in **Settings, Plugins, Discover**.

This repository only holds an index: one file per plugin in [`index/`](index). The packages stay in each author's own GitHub releases.

## Publish a plugin

1. Build and sign your package with the Claude Halo CLI (see the [distribution guide](https://zeldown.github.io/claude-halo/plugins/latest/distribution/)):

   ```sh
   claude-halo plugin keygen author.key
   claude-halo plugin pack path/to/plugin --key author.key --out dist
   ```

2. Attach `dist/<id>-<version>.haloplugin` to a release of your plugin's repository.
3. Open a pull request here that adds or updates `index/<id>.json`:

   ```json
   {
   	"$schema": "../schema/entry.schema.json",
   	"id": "dev.example.deploy",
   	"name": "Deploy",
   	"description": "Deploy and roll back services, with a preview before each action.",
   	"author": "Example",
   	"homepage": "https://github.com/example/halo-deploy",
   	"versions": [
   		{
   			"version": "1.2.0",
   			"api": 2,
   			"url": "https://github.com/example/halo-deploy/releases/download/v1.2.0/dev.example.deploy-1.2.0.haloplugin",
   			"sha256": "<printed by plugin pack>",
   			"size": 734003,
   			"key": "<the second line of author.pub>",
   			"permissions": { "exec": ["kubectl"] },
   			"contributes": { "commands": [{ "id": "deploy", "title": "Deploy", "risk": "high" }] }
   		}
   	]
   }
   ```

   `permissions`, `maxUrgency` and `contributes` repeat your `halo-plugin.json`, so that Halo can show what a plugin asks for before downloading it.

## What the checks do

On every pull request, the CI:

- checks each entry against [the schema](schema/entry.schema.json);
- downloads every new version, compares its size and SHA-256, and checks its signature by the listed key;
- checks that `MANIFEST.sha256` lists exactly the files of the package, and that the manifest matches the entry;
- refuses script and installer files, and scans the package with ClamAV;
- refuses a key change that is not signed by the previous key.

A person reviews the first version of every plugin and every version that asks for more than the previous one. After the merge, the index is signed with the registry key and published on GitHub Pages; Halo refuses an index that this key did not sign.

## Run the checks locally

```sh
node tools/verify.mjs index/dev.example.deploy.json
```

Requires Node 22 and `unzip`.
