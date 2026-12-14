# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (C) 2026 Uri Herrera <uri_herrera@nxos.org>

"""Unprivileged regressions: real archive round trips and stubbed mount failures."""
import gzip
import lzma
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def functions(path):
    return '\n'.join(re.findall(r'(?ms)^[A-Za-z_][A-Za-z_0-9]*\s*\(\)\s*\{.*?^}', (ROOT / path).read_text()))


class ShellRegressions(unittest.TestCase):
    def shell(self, script, *args, shell='sh'):
        return subprocess.run([shell, '-c', script, 'test', *map(str, args)], capture_output=True, text=True)

    def check_shell(self, script, *args, shell='sh'):
        result = self.shell(script, *args, shell=shell)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    @unittest.skipUnless(os.environ.get('INITRAMFS_HOOK_FUNCTIONS'),
                         'Set INITRAMFS_HOOK_FUNCTIONS to the real initramfs-tools helper')
    def test_dwarfs_binary_staged_at_launcher_path(self):
        # Exercise Debian's actual copy_exec, with an initially absent directory.
        helper = os.environ['INITRAMFS_HOOK_FUNCTIONS']
        hook = (ROOT / 'hooks/casper').read_text()
        statement = next(line.strip() for line in hook.splitlines()
                         if line.strip().startswith('copy_exec /usr/lib/dwarfs-tools/dwarfs-universal'))
        args = shlex.split(statement)
        target = args[2] if len(args) > 2 else args[1]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'dwarfs-universal'
            source.write_text('#!/bin/sh\nexit 0\n')
            source.chmod(0o755)
            stage = root / 'initramfs'
            stage.mkdir()
            self.check_shell('''
                . "$1"
                verbose=n
                DESTDIR=$4
                copy_exec "$2" "$3"
            ''', helper, source, target, stage)
            expected = stage / 'usr/lib/dwarfs-tools/dwarfs-universal'
            self.assertTrue(expected.is_file(), 'DwarFS launcher target is absent from initramfs')
            self.assertTrue(os.access(expected, os.X_OK))
            self.assertEqual(expected.read_bytes(), source.read_bytes())

    def test_probe_falls_back_after_fstype_failure(self):
        self.check_shell(functions('scripts/casper-helpers') + '''
            fstype() { return 1; }
            blkid() { printf 'ext4\\n'; }
            [ "$(get_fstype /dev/null)" = ext4 ]
        ''')

    def test_loop_attachment_failure_propagates(self):
        self.check_shell(functions('scripts/casper-helpers') + '''
            MP_QUIET=-q
            modprobe() { return 0; }
            udevadm() { return 0; }
            losetup() { return 1; }
            setup_loop /missing loop '/sys/block/loop*' && exit 1
            exit 0
        ''')

    def test_loop_attachment_is_atomic(self):
        self.check_shell(functions('scripts/casper-helpers') + '''
            MP_QUIET=-q
            modprobe() { return 0; }
            udevadm() { return 0; }
            losetup() {
                [ "$#" = 3 ] && [ "$1" = --find ] && [ "$2" = --show ] &&
                    [ "$3" = '/path with spaces/root.img' ] || return 1
                printf '/dev/loop7\\n'
            }
            [ "$(setup_loop '/path with spaces/root.img' loop '/sys/block/loop*')" = /dev/loop7 ]
        ''')

    def test_size_lookup_does_not_unmount_callers_mount(self):
        self.check_shell(functions('scripts/casper-helpers') + '''
            doumount=1
            du() { printf '100\\t%s\\n' "$2"; }
            umount() { exit 80; }
            [ "$(fs_size '' '/path with spaces' used)" = 105 ]
        ''')

    def test_existing_device_is_bound_to_requested_target(self):
        self.check_shell(functions('scripts/casper-helpers') + '''
            where_is_mounted() { printf '/already mounted\\n'; }
            mount() { printf '%s\\n' "$*"; }
            [ "$(try_mount /dev/test /target rw)" = '-o remount,rw /dev/test /already mounted
-o bind /already mounted /target' ]
        ''')

    def test_image_detection_handles_spaces_and_literal_glob_names(self):
        with tempfile.TemporaryDirectory(prefix='casper medium ') as directory:
            medium = Path(directory)
            (medium / 'casper').mkdir()
            image = medium / 'casper' / '*.dwarfs'
            image.touch()
            self.check_shell(functions('scripts/casper') + '''
                LIVE_MEDIA_PATH=casper
                is_casper_path "$1" || exit 1
                rm "$1/casper/"'*.dwarfs'
                is_casper_path "$1" && exit 2
                exit 0
            ''', medium)

    def test_missing_device_stops_probe_before_mount(self):
        self.check_shell(functions('scripts/casper') + '''
            mount() { exit 90; }
            check_dev ignored /nonexistent/casper-device && exit 1
            exit 0
        ''')

    def test_copy_failure_keeps_original_mounted(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'medium'
            source.mkdir()
            self.check_shell(functions('scripts/casper') + '''
                fs_size() { printf '1\\n'; }
                mount() { return 0; }
                cp() { return 1; }
                umount() { [ "$1" != "$source" ] || exit 90; }
                source=$1
                copy_live_to "$source" ram && exit 1
                exit 0
            ''', source)

    def test_snapshot_options_are_honored(self):
        self.check_shell(functions('bin/casper-snapshot') + '''
            PROGRAM=casper-snapshot
            Parse_args --cow /tmp --device /dev/test --output '/tmp/output image' --type squashfs
            Mount_device() { [ "$1" = /dev/test ] || exit 90; }
            Defaults
            [ "$DEV" = /dev/test ] && [ "$DEST" = '/tmp/output image' ] && [ "$TYPE" = squashfs ]
        ''', shell='bash')

    def test_snapshot_cleanup_has_no_bare_rm(self):
        self.check_shell(functions('bin/casper-snapshot') + '''
            SNAP_MOUNTED=yes
            SNAP_CREATED_DIR=yes
            MOUNTP=/test
            rm() { exit 90; }
            umount() { [ "$1" = /test ]; }
            rmdir() { [ "$1" = /test ]; }
            Clean
        ''', shell='bash')

    def test_nfs_options_do_not_accumulate(self):
        self.check_shell(functions('scripts/casper') + """
            MP_QUIET=-q
            quiet=y
            NFSROOT=server:/live
            NFSOPTS=vers=3
            mountpoint=/cdrom
            modprobe() { return 0; }
            nfsmount() { [ "$1" = -o ] && [ "$2" = nolock,ro,vers=3 ]; }
            is_casper_path() { return 0; }
            matches_uuid() { return 0; }
            do_nfsmount || exit 1
            do_nfsmount || exit 2
            [ "$NFSOPTS" = vers=3 ]
        """)

    def test_base_path_uses_longest_component_prefix(self):
        self.check_shell(functions('scripts/casper-helpers') + """
            realpath() { printf '/media/data/file\\n'; }
            awk() {
                command awk "$1" "$2" "$3" <<'MOUNTS'
root / rootfs rw 0 0
/dev/one /media ext4 rw 0 0
/dev/two /media/dat ext4 rw 0 0
/dev/three /media/data ext4 rw 0 0
/dev/four /media/data-long ext4 rw 0 0
MOUNTS
            }
            [ "$(base_path ignored)" = /media/data ]
        """)

    def test_snapshot_cpio_roundtrip(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source'
            source.mkdir()
            (source / '.hidden').write_text('keep me')
            (source / '.wh.deleted').write_text('exclude me')
            dest = root / 'snapshot.cpio.gz'
            self.check_shell(functions('bin/casper-snapshot') + """
                set -o pipefail
                COW=$1
                DEST=$2
                TYPE=cpio
                Do_snapshot
            """, source, dest, shell='bash')
            unpack = root / 'unpack'
            unpack.mkdir()
            subprocess.run(['cpio', '-id', '--quiet'], input=gzip.decompress(dest.read_bytes()), cwd=unpack, capture_output=True, check=True)
            self.assertEqual((unpack / '.hidden').read_text(), 'keep me')
            self.assertFalse((unpack / '.wh.deleted').exists())

    def test_iso_url_alias(self):
        self.check_shell(functions('scripts/casper') + """
            cat() { printf 'quiet iso-url=https://example.invalid/live.iso\\n'; }
            parse_cmdline
            [ "$NETBOOT" = url ] && [ "$URL" = https://example.invalid/live.iso ]
        """)

    def test_netboot_user_agent(self):
        for interactive in ('', 'y'):
            with self.subTest(interactive=interactive):
                expected = 'nx-casper/2.0.1 (amd64)' + ('' if interactive else ' non-interactive')
                output = self.check_shell(functions('scripts/casper') + """
                    CASPER_VERSION=2.0.1
                    DPKG_ARCH=amd64
                    INTERACTIVE_NETBOOT=$1
                    quiet=y
                    URL=https://example.invalid/live.iso
                    mountpoint=/cdrom
                    modprobe() { return 0; }
                    wget() { [ "$1" = -U ] || exit 90; printf '%s' "$2"; }
                    mount() { return 0; }
                    is_casper_path() { return 0; }
                    matches_uuid() { return 0; }
                    do_urlmount
                """, interactive)
                self.assertEqual(output, expected)

    def test_iso_discovery_preserves_existing_mounts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'image.iso').touch()
            self.check_shell(functions('scripts/casper-helpers') + """
                wait_for_devs() { return 0; }
                subdevices() { printf 'device\\n'; }
                sys2dev() { printf '/dev/test\\n'; }
                get_fstype() { printf 'ext4\\n'; }
                where_is_mounted() { printf '%s\\n' "$medium"; }
                umount() { exit 90; }
                sleep() { return 0; }
                medium=$1
                find_path /image.iso "$medium/probe" ro || exit 1
                [ "$FOUNDDEV" = /dev/test ] && [ "$FOUNDPATH" = "$medium/image.iso" ] || exit 2
                find_path /missing.iso "$medium/probe" ro && exit 3
                exit 0
            """, root)

    def test_gpt_mbr_entries_restored_even_on_append_failure(self):
        for fail in (0, 1):
            with self.subTest(fail=fail), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                disk = root / 'disk'
                original = bytes(range(256)) * 4
                disk.write_bytes(original)
                self.check_shell(functions('scripts/casper-helpers') + """
                    medium=$1
                    fail_append=$2
                    disk=$medium/disk
                    udevadm() { return 0; }
                    root_persistence_label() { printf 'nx-test-nonexistent-label\\n'; }
                    mktemp() { command mktemp "$medium/stash-XXXXXX"; }
                    blockdev() {
                        case "$1" in --getss) printf '512\\n' ;; *) printf '536870912\\n' ;; esac
                    }
                    sfdisk() {
                        case "$*" in
                            -d*) printf 'label: gpt\\n' ;;
                            *'-o end') printf 'End\\n4095\\n' ;;
                            *'-a')
                                dd if=/dev/zero of="$disk" bs=1 seek=462 count=48 conv=notrunc 2>/dev/null
                                return "$fail_append"
                                ;;
                            *) printf 'one\\ntwo\\n' ;;
                        esac
                    }
                    find_or_create_persistent_partition "$disk"
                    result=$?
                    [ "$result" = "$fail_append" ]
                """, root, fail)
                self.assertEqual(disk.read_bytes(), original)
                self.assertEqual(list(root.glob('stash-*')), [])

    def test_s390_device_id_and_attributes(self):
        result = self.check_shell(functions('scripts/casper') + """
            read() {
                for variable in "$@"; do :; done
                case "$variable" in
                    RET) RET= ;;
                    zdev) zdev='0.0.1234,0.0.5678' ;;
                    zdev_attrs) zdev_attrs='portno=1 layer2=0' ;;
                    proto) proto=dhcp ;;
                    vlanid) vlanid= ;;
                    url) url=https://example.invalid/live.iso ;;
                    http_proxy) http_proxy= ;;
                    *) return 1 ;;
                esac
            }
            lszdev() { printf '0.0.1234\\n'; }
            chzdev() {
                [ "$#" -eq 4 ] && [ "$2" = '0.0.1234,0.0.5678' ] &&
                    [ "$3" = portno=1 ] && [ "$4" = layer2=0 ] || exit 90
                return 1
            }
            ls() { printf 'lo\\neth0\\n'; }
            configure_networking() { return 0; }
            do_netmount() { [ "$INTERACTIVE_NETBOOT" = y ]; }
            do_interactive_netmount
        """)
        self.assertIn('Failed to configure 0.0.1234,0.0.5678.', result)

    def test_iso_parameter_path_is_shell_escaped(self):
        with tempfile.TemporaryDirectory() as directory:
            param = Path(directory) / 'param.conf'
            script = (ROOT / 'scripts/casper-premount/20iso_scan').read_text()
            script = script.replace('. /scripts/casper-functions', ':').replace('. /scripts/casper-helpers', ':')
            script = script.replace('/conf/param.conf', str(param))
            expected = '/isodevice/iso"$dollar`literal`\\name.iso'
            self.check_shell("""
                expected=$1
                cat() { printf 'iso-scan/filename=/image.iso\\n'; }
                find_path() { FOUNDPATH=$expected; }
            """ + script + '\n. "' + str(param) + '"\n[ "$LIVEMEDIA" = "$expected" ] && [ "$LIVEMEDIA_OFFSET" = 0 ]', expected)

    def test_uuid_regeneration_roundtrip(self):
        for suffix, compress, decompress in [('.gz', gzip.compress, gzip.decompress), ('.lz', lambda data: lzma.compress(data, format=lzma.FORMAT_ALONE), lambda data: lzma.decompress(data, format=lzma.FORMAT_ALONE))]:
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory(prefix='casper uuid ') as directory:
                root = Path(directory)
                source = root / 'source'
                source.mkdir()
                (source / 'conf').mkdir()
                (source / 'conf/uuid.conf').write_text('old\n')
                (source / 'payload').write_text('preserved\n')
                (source / 'payload-link').symlink_to('payload')
                archive = subprocess.run(['cpio', '--quiet', '-o', '-H', 'newc'], input=b'conf\nconf/uuid.conf\npayload\npayload-link\n', cwd=source, capture_output=True, check=True).stdout
                image = root / ('original' + suffix)
                image.write_bytes(compress(archive))
                output = root / 'output'
                output.mkdir()
                marker = output / 'casper-uuid-existing'
                marker.write_text('old\n')
                env = dict(os.environ, TMPDIR=str(root))
                result = subprocess.run(['sh', str(ROOT / 'bin/casper-new-uuid'), str(image), 'output', 'output'], cwd=root, env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                unpack = root / 'unpacked'
                unpack.mkdir()
                subprocess.run(['cpio', '-id', '--quiet'], input=decompress((output / ('initrd' + suffix)).read_bytes()), cwd=unpack, capture_output=True, check=True)
                self.assertEqual((unpack / 'payload').read_text(), 'preserved\n')
                self.assertTrue((unpack / 'payload-link').is_symlink())
                self.assertEqual(marker.read_text(), (unpack / 'conf/uuid.conf').read_text())
                self.assertNotEqual(marker.read_text(), 'old\n')
                self.assertEqual(list(root.glob('casper-uuid-*')), [])

    def test_corrupt_initramfs_does_not_replace_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'bad.gz').write_bytes(b'corrupt')
            output = root / 'initrd.gz'
            output.write_bytes(b'keep')
            result = subprocess.run(['sh', str(ROOT / 'bin/casper-new-uuid'), str(root / 'bad.gz')], cwd=root, env=dict(os.environ, TMPDIR=str(root)), capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(output.read_bytes(), b'keep')
            self.assertEqual(list(root.glob('casper-uuid-*')), [])


if __name__ == '__main__':
    unittest.main()
