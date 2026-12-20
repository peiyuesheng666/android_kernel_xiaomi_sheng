# SPDX-License-Identifier: GPL-2.0-only
"""Validate the complete selected upstream overlay; reject partial application."""
import functools, hashlib, json, os
from pathlib import Path
EXPECTED_RECEIPT_SHA256 = '79221866a128924c43534e85fdd6f32f4e8c552bb45ba3d692a6fc3f287e6c00'
@functools.lru_cache(maxsize=1)
def validated_files():
    project=Path(os.environ['PROJECT_ROOT'])
    root=Path(os.environ['BUILD_ROOT'])
    path=project/'provenance/android-lts-6.18.39.json'
    assert hashlib.sha256(path.read_bytes()).hexdigest()==EXPECTED_RECEIPT_SHA256
    receipt=json.loads(path.read_text())
    assert hashlib.sha256((project/receipt['patch']).read_bytes()).hexdigest()==receipt['patch_sha256']
    adaptation=project/'provenance/android-lts-adaptation.json'
    assert hashlib.sha256(adaptation.read_bytes()).hexdigest()=='6dd9f522677c0399b03d847ab82f61bdadc77e28169e1bda753497fa4d40193d'
    delta=json.loads(adaptation.read_text())
    assert delta['base_contract_sha256']==EXPECTED_RECEIPT_SHA256
    assert hashlib.sha256((project/delta['patch']).read_bytes()).hexdigest()==delta['patch_sha256']
    expected=dict(receipt['files'])
    for name,item in delta['files'].items():
        assert expected[name]['after']==item['before']
        expected[name]=item
    compatibility=project/'provenance/ksu-kmi32-compatibility.json'
    assert hashlib.sha256(compatibility.read_bytes()).hexdigest()=='ce29a23bc414e4d9255d6851552db1682189ab116ed34a065e1bdb525b689f82'
    kmi=json.loads(compatibility.read_text())
    assert hashlib.sha256((project/kmi['patch']).read_bytes()).hexdigest()==kmi['patch_sha256']
    for name,item in kmi['files'].items():
        if name in expected:
            assert expected[name]['after']==item['before']
        expected[name]=item
    current_abi=project/'provenance/ksu-sp-el0-compatibility.json'
    assert hashlib.sha256(current_abi.read_bytes()).hexdigest()=='360e396b94cb91ef45ffe049f611942f2a21e7294ec517f57b57f1e178209339'
    current=json.loads(current_abi.read_text())
    assert hashlib.sha256((project/current['patch']).read_bytes()).hexdigest()==current['patch_sha256']
    for name,item in current['files'].items():
        if name in expected:
            assert expected[name]['after']==item['before'], name
        expected[name]=item
    native_path=project/'provenance/native-layout-restoration.json'
    assert hashlib.sha256(native_path.read_bytes()).hexdigest()=='37f5cfdb605e8285480ae4aeee4d6d8e3294b8a07a08edb20489033100c7e8d5'
    native=json.loads(native_path.read_text())
    assert hashlib.sha256((project/native['patch']).read_bytes()).hexdigest()==native['patch_sha256']
    for name,item in native['files'].items():
        if name in expected:
            assert expected[name]['after']==item['before'], name
        expected[name]=item
    mount_fix=project/'provenance/magisk-mount-source-root.json'
    assert hashlib.sha256(mount_fix.read_bytes()).hexdigest()=='0cbb92cb9be55e8882f55892b6d560bc03131f249258a08e237da3b7dcd98ef6'
    fix=json.loads(mount_fix.read_text())
    assert hashlib.sha256((project/fix['patch']).read_bytes()).hexdigest()==fix['patch_sha256']
    for name,item in fix['files'].items():
        assert name in expected and expected[name]['after']==item['before'], name
        expected[name]=item
    pystore_path=project/'provenance/pystore-boot-only.json'
    assert hashlib.sha256(pystore_path.read_bytes()).hexdigest()=='5327c04ed5dbcd8a4ca4b6dc46995b2d459fca8ed05ab614cb8b36b882a06865'
    pystore=json.loads(pystore_path.read_text())
    assert hashlib.sha256((project/pystore['patch']).read_bytes()).hexdigest()==pystore['patch_sha256']
    for name,item in pystore['files'].items():
        assert name in expected and expected[name]['after']==item['before'], name
        expected[name]=item
    pystore_path=project/'provenance/bootlog-no-node.json'
    assert hashlib.sha256(pystore_path.read_bytes()).hexdigest()=='bbf75283dc19962fa95fafba45f09fa593d0f7c485389f1dffa84feaa7c8ccae'
    pystore=json.loads(pystore_path.read_text())
    assert hashlib.sha256((project/pystore['patch']).read_bytes()).hexdigest()==pystore['patch_sha256']
    for name,item in pystore['files'].items():
        assert name in expected and expected[name]['after']==item['before'], name
        expected[name]=item
    ksu_restore_path=project/'provenance/restore-ksu-kmi32-sp-el0.json'
    assert hashlib.sha256(ksu_restore_path.read_bytes()).hexdigest()=='3153e22443db50b2eceaf81ec146e20af8c93f5fbff4d3396b8f846314340da0'
    ksu_restore=json.loads(ksu_restore_path.read_text())
    assert hashlib.sha256((project/ksu_restore['patch']).read_bytes()).hexdigest()==ksu_restore['patch_sha256']
    for name,item in ksu_restore['files'].items():
        if name in expected:
            assert expected[name]['after']==item['before'], name
        expected[name]=item
    # The 6.18.39 upstream branch defaults to KG6. This port restores KG5.
    constants_file='k618/ws/common/bazel/constants.scl'
    assert expected[constants_file]['after']=='2b1c5e7dcd96f2958075a938709703d4a018162783d7370a0a0bc58634a433f4'
    expected[constants_file]={'after':'82e459ef5daab037838c2c7afb1f1b4034f76ba2f89f9c25ae6bd6bcba478265'}
    common=root/'k618/ws/common'
    constants=(common/'build.config.constants').read_text().splitlines()
    assert 'BRANCH="android17-6.18"' in constants and 'KMI_GENERATION=5' in constants
    assert (common/'localversion-sheng-kmi').read_text()=='-android17-5\n', 'KMI generation mismatch'
    f2fs_receipt_path=project/'provenance/f2fs-encrypted-gc-data-queue.json'
    assert hashlib.sha256(f2fs_receipt_path.read_bytes()).hexdigest()=='9ff4e0a6925a4e85a491418e9ef6656dda90c98e7f510f7a17a9393d5ca90803'
    f2fs_receipt=json.loads(f2fs_receipt_path.read_text())
    assert f2fs_receipt['commit']=='d958b06e60000d0813567896bca72af08f963317'
    f2fs_file='k618/ws/common/fs/f2fs/cache.c'
    assert set(f2fs_receipt['files'])=={f2fs_file}
    assert expected[f2fs_file]['after']==f2fs_receipt['files'][f2fs_file]['before']
    expected[f2fs_file]=f2fs_receipt['files'][f2fs_file]
    budget=project/'provenance/sheng-bootlog-budget.json'
    assert hashlib.sha256(budget.read_bytes()).hexdigest()=='9b000450f09db1086f059ab03c6627d596105b48c92d53d9a574038c73075d64'
    change=json.loads(budget.read_text())['files']['k618/ws/common/drivers/misc/sheng_bootlog.c']
    assert expected['k618/ws/common/drivers/misc/sheng_bootlog.c']['after']==change['before']
    expected['k618/ws/common/drivers/misc/sheng_bootlog.c']=change
    # Preserve KG5 task offsets with the device's SysV IPC support enabled.
    sched = 'k618/ws/common/include/linux/sched.h'
    assert expected[sched]['after'] == '4cc63d8f3c20ab300d00e84b931a85b32d82186fe611263157282e56c73978a3'
    expected[sched] = {'after': 'b5574fe716be43cb477d374c9a3f9b6bac4032d995a3fc6ab0e5a716a0a1d0f8'}
    for name,item in expected.items():
        path=root/name
        got=hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
        assert got==item['after'], 'Incomplete or modified Android LTS source: '+name
    return expected
def android_lts_matches(name, got):
    item=validated_files().get(name)
    return item is not None and item['after']==got
if __name__=='__main__':
    print('Verified Android LTS 6.18.39: %d pinned source files' % len(validated_files()))
