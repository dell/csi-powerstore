### Examples for storage classes

For the driver to work you need storage classes created in the Kubernetes cluster. 
You can take the ones located here as example and modify them as you see fit. 

You can change following parameters: 

- *arrayIP*: specifies what array driver should use to provision volumes, 
if not specified driver will use array specified as `default` in `helm/config.yaml`
- *FsType*: specifies what filesystem type driver should use, possible variants `ext4`, `xfs`, `nfs`,
if not specified driver will use `ext4` by default

For MTV cold-migration imports, see `powerstore-import.yaml`. It enables volume import on the StorageClass and is intended for RDM-backed source volumes.
The PVC names the source PowerStore volume with the annotation `import.storage.dell.com/volumeName`. The driver reads the annotation from the PVC through the Kubernetes API and clones that volume; the csi-metadata-retriever is not required for import.

Import StorageClass parameters:

- `arrayID`: required; the array that holds the source volume.
- `import.storage.dell.com/enabled`: must be `"true"` to allow imports.
- `import.storage.dell.com/allowedNamespaces`: required; comma-separated namespaces allowed to import (for MTV, the plan's target namespace).
- `import.storage.dell.com/allowedSources`: optional; newline-delimited list of source volume names that may be imported.
- `import.storage.dell.com/allowMappedSource`: optional, default `"false"`. A source that still has a PowerStore host mapping is rejected unless this is `"true"`. For MTV cold migration of RDM disks, set it to `"true"`: the source VM is powered off, but the RDM LUN stays mapped to the ESXi host.

Behavior of an import-enabled StorageClass:

- Use it only for imports. A PVC without the `import.storage.dell.com/volumeName` annotation is rejected; use a separate StorageClass for normal provisioning.
- PVC labels are not merged into the CSI request parameters for this StorageClass.
- Only block volumes can be imported; NFS StorageClasses are rejected.
- Replication is not supported for imports: a StorageClass with replication enabled is rejected. A PVC that has both the import annotation and a `dataSource` is rejected.
- All block transports are supported. Import is validated on iSCSI and NVMe/TCP; on arrays configured for FC or NVMe/FC the import proceeds with a non-blocking note in the `VolumeImportStarted` event.
- The imported volume is a clone; the source volume and its host mappings are not changed. To roll back a migration, power the source VM back on, then delete the PVC to remove the clone.

If you want you can also add topology constraints by adding `allowedTopologies` parameter
```yaml
allowedTopologies:
  - matchLabelExpressions: 
      - key: csi-powerstore.dellemc.com/12.34.56.78-iscsi
# replace "-iscsi" with "-fc" or "-nfs" at the end to use FC or NFS enabled hosts
# replace "12.34.56.78" with PowerStore endpoint IP
        values:
          - "true"
```
