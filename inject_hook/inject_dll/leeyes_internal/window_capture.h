#pragma once

// Debug-only window snapshots for the background sweep (private desktop).
namespace LeeyesInternal
{
bool InstallWindowCapture();
void ShutdownWindowCapture();
}
