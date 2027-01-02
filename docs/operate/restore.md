# Backup and restore in containers

> [Backup](../storage/backup.md) says what has to be copied, in which order, and what a restore does. These are the commands.

> [!CAUTION]
> Never copy a backup to where a server waits for its volume. It starts as soon as `FORMAT` is there, and serves the backup without a restore.

What a container's **main process** shows is kept in its log. `restore` doesn't show a recovery key that's typed, so the log has none; it does have the accounts' names and what's wrong with the backup. What `exec` prints isn't kept.

## With Podman

In the directory of the [first start](deploy-server.md#with-podman), with its `image` and `hopmail`. The volume is `./volume`, so [take the backup](../storage/backup.md#taking-one) with `volume=$PWD/volume`. To restore one:

```sh
podman stop hopmail && podman rm hopmail
mv volume volume.old && mkdir volume && cp -a /backup/hopmail-2027-01-02/. volume
mv keys keys.old && mkdir keys    # only if the root key is lost, or to rehearse that
podman run --rm -it --log-driver=none --userns=keep-id:uid=65532,gid=65532 --read-only --cap-drop=all \
  --security-opt=no-new-privileges -v ./server.toml:/etc/hopmail/server.toml:ro,Z \
  -v ./keys:/etc/hopmail/keys:Z -v ./volume:/var/lib/hopmail:Z $image restore
hopmail -d --name hopmail -p 993:993 -p 443:443 -p 24:24 $image
```

`keys` can be written to here, unlike for the server: that's where the recovery key puts the root key.

## In a cluster

> [!NOTE]
> Nobody has run these steps on a cluster yet, only the two pods and what's run in them, with Podman. [Rehearse](../storage/backup.md#rehearse) them before you need them.

The server's image has no shell, and the chart's pod only ever runs the server, so two pods of their own do this: [files.yaml](../../charts/hopmail-server/examples/files.yaml) has a shell beside the volume, and [restore.yaml](../../charts/hopmail-server/examples/restore.yaml) runs `restore`. Set the claim in both, and the version. The names are those of [the example for Flux](deploy-server.md#with-flux): namespace `mail`, release `hopmail`, claim `hopmail-mail`.

### Taking a backup

If the storage has snapshots, a `VolumeSnapshot` of the claim is one (BAK.2). Keep a copy outside the cluster too. Otherwise, beside the running server, in the order of BAK.2:

```sh
kubectl apply -f files.yaml && kubectl -n mail wait --for=condition=Ready --timeout=5m pod/hopmail-files
kubectl -n mail exec hopmail-files -- sh -ec '
  cd /var/lib/hopmail; server=accounts/00000000000000000000000000000000
  tar -cf - $server $(find accounts -mindepth 2 -maxdepth 2 -name "journal*" ! -path "$server/*") \
    $(find accounts -mindepth 2 -maxdepth 2 -name objects) keyring keyring.2 recovery recovery.2 FORMAT
' > hopmail-2027-01-02.tar
kubectl -n mail delete pod hopmail-files
tar -tf hopmail-2027-01-02.tar | tail -n 1    # FORMAT, or it was cut short: take it again
```

Add no account meanwhile: it might be in the server's journal, but not in the backup, which then can't be restored.

### Restoring

1. Stop the server, and keep Flux from starting it. Without Flux, leave out its commands.

   ```sh
   flux -n mail suspend helmrelease hopmail
   kubectl -n mail scale statefulset hopmail-server --replicas=0
   kubectl -n mail wait --for=delete pod/hopmail-server-0 --timeout=2m
   ```
2. Make a second claim, and leave the old one alone: it may still have what the backup hasn't. In Git, add `hopmail-mail-2` beside it, with the same annotation, and set `persistence.existingClaim` to it. Set it in `files.yaml` and `restore.yaml`. With a snapshot, name that as the claim's `dataSource`, and skip step 3.
3. Put the backup in place:

   ```sh
   kubectl apply -f files.yaml && kubectl -n mail wait --for=condition=Ready --timeout=5m pod/hopmail-files
   kubectl -n mail exec -i hopmail-files -- tar -xf - -C /var/lib/hopmail < hopmail-2027-01-02.tar
   kubectl -n mail delete pod hopmail-files
   ```
4. Restore it. `attach` shows only what comes next: press Enter to be asked again. The recovery key is asked for if there's no root key, then a `yes`.

   ```sh
   kubectl apply -f restore.yaml && kubectl -n mail wait --for=condition=Ready --timeout=5m pod/hopmail-restore
   kubectl -n mail logs hopmail-restore -c restore
   kubectl -n mail attach -it hopmail-restore -c restore
   kubectl -n mail logs hopmail-restore -c restore --tail=5    # "Restored", or why not
   ```

   To run it again, delete the pod and apply it once more.
5. If only the recovery key was left, make the root key's Secret from what it yielded, or encrypt it into Git:

   ```sh
   (umask 077; kubectl -n mail exec hopmail-restore -c keys -- cat /etc/hopmail/keys/root.key > root.key)
   kubectl -n mail create secret generic hopmail-root-key --from-file=root.key
   ```
6. Start the server, on the new claim:

   ```sh
   kubectl -n mail delete pod hopmail-restore
   flux -n mail resume helmrelease hopmail    # without Flux: helm upgrade, with the new claim
   kubectl -n mail scale statefulset hopmail-server --replicas=1
   ```

To rehearse, do the same in another namespace, with a release of its own that's scaled to 0 before the copy, and no root key.

---
<small>Related: [Backup](../storage/backup.md) · [Server](deploy-server.md) · [Keys](../storage/keys.md)</small>
