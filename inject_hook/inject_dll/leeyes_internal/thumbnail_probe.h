#pragma once

// Debug-only thumbnail probe.
//
// The list item's LVIF_IMAGE is not proof that a thumbnail exists: Leeyes leaves
// iImage at 0 for both "first thumbnail" and "no thumbnail".  This probe reads the
// pixels of the image that the ListView actually points at, so the harness can
// distinguish a real thumbnail from the placeholder.
//
// Enabled by [InternalHook] ThumbnailProbe=1 (default 0), diagnostic Debug builds
// only.  Writes <inject_dll>_thumbnail_probe.txt.

namespace LeeyesInternal
{

bool InstallThumbnailProbe();
void ShutdownThumbnailProbe();

}
