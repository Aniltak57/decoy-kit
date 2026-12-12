# Splunk app: decoy_kit

1. Create an index (default name `deception`) and an HTTP Event Collector token that writes to it.
2. Set the beacon's `splunk_hec` sink (`url`, `index`, `token_env`) and export the token on the beacon host.
3. Render the saved searches with your decoys' names:

   ```bash
   decoyctl detections -o build/detections
   cp build/detections/splunk/savedsearches.conf splunk-app/decoy_kit/default/
   ```

4. Package and install the app (`tar czf decoy_kit.tgz -C splunk-app decoy_kit`), or copy the folder to `$SPLUNK_HOME/etc/apps/`.

The saved searches assume these indexes: `deception` (beacon), `wineventlog` (DC Security logs), `aws` (CloudTrail), `azure` (Entra ID and Key Vault), `email` (mail logs). Edit `savedsearches.conf` if yours differ, and attach your alert actions (notable event, SOAR, paging) to each search.
