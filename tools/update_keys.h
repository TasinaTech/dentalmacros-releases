// The public keys that sign Dental Macros' update manifests. An update is
// offered only when its manifest is signed by one of these keys. The private
// keys never enter this repository. How keys are made, stored and replaced
// is in docs\update-channel.md.
//
// Each entry: the key's name (the manifest's "keyid"), then the public key as
// X followed by Y, 128 lower-case hex characters. packaging\
// update-manifest.ps1 reads this file too, so it refuses to publish a
// manifest that this build could not verify. Keep one entry per line.
#pragma once

namespace upd {

struct UpdateKey {
    const char* id;
    const char* xy;
};

// To replace a key: add the new key here and ship that release, then sign
// with both keys for a while, then with the new key alone. Remove the old
// line only once no supported release still needs it.
#if defined(DM_UPDATE_TEST_KEY_ID)
// The live update test's sandbox key, and only that key: see the test origin
// in update_manifest.h. The app cannot be built with it.
inline constexpr UpdateKey kUpdateKeys[] = {
    {DM_UPDATE_TEST_KEY_ID, DM_UPDATE_TEST_KEY_XY},
};
#else
inline constexpr UpdateKey kUpdateKeys[] = {
    {"dm-update-1", "64f2e5a6ac54404139736f24fe937a1f5785a86fcb38f42f065217980e5ef7d6b55a01f282b5fcc7d0dd5ecb399c1228b5fc2ee465513def00959c9290dc0121"},
    // Standby: its private half is kept only in the offline backup, never
    // in Actions. If dm-update-1 is lost or leaks, copies from 1.0 on still
    // accept a manifest signed with this key (docs\update-channel.md, Keys).
    {"dm-update-2", "e37e5ff4ebc84bb1ea7ca7bf1883adbdefc1bbc4776b3f2b1818c16ea101949a7a97057a829f008eded2b5814a0c9e673c44d0494af41a25ef6e77bc77299e0a"},
};
#endif

}  // namespace upd
