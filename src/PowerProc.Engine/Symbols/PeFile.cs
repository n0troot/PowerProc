using System;
using System.IO;
using System.Text;

namespace PowerProc.Symbols
{
    /// <summary>The few PE header facts PowerProc needs: the PDB signature, size, timestamp and whether it is .NET.</summary>
    public sealed class PeImageInfo
    {
        public string Path { get; internal set; }
        public ushort Machine { get; internal set; }
        public bool Is64Bit { get; internal set; }
        public uint TimeDateStamp { get; internal set; }
        public uint SizeOfImage { get; internal set; }
        /// <summary>PDB file name from the CodeView record, e.g. "ntdll.pdb".</summary>
        public string PdbName { get; internal set; }
        public Guid PdbGuid { get; internal set; }
        public int PdbAge { get; internal set; }
        /// <summary>Has a CLR header: a .NET assembly (IL or mixed).</summary>
        public bool IsManaged { get; internal set; }
        public bool HasPdb => !string.IsNullOrEmpty(PdbName);
        /// <summary>The symbol-store key, GUID (no dashes, upper case) followed by the age in hex.</summary>
        public string PdbKey => HasPdb ? PdbGuid.ToString("N").ToUpperInvariant() + PdbAge.ToString("X") : null;
    }

    public static class PeFile
    {
        /// <summary>Reads the headers of a PE file on disk. Returns null when it isn't a readable PE image.</summary>
        public static PeImageInfo Read(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.RandomAccess);
                using var br = new BinaryReader(fs);
                if (fs.Length < 0x40 || br.ReadUInt16() != 0x5A4D) return null; // MZ
                fs.Position = 0x3C;
                int peOff = br.ReadInt32();
                if (peOff <= 0 || peOff > fs.Length - 24) return null;
                fs.Position = peOff;
                if (br.ReadUInt32() != 0x00004550) return null; // PE\0\0
                var info = new PeImageInfo { Path = path };
                info.Machine = br.ReadUInt16();
                int sections = br.ReadUInt16();
                info.TimeDateStamp = br.ReadUInt32();
                fs.Position += 8;
                int optSize = br.ReadUInt16();
                fs.Position += 2;
                long opt = fs.Position;
                ushort magic = br.ReadUInt16();
                info.Is64Bit = magic == 0x20B;
                fs.Position = opt + 56;
                info.SizeOfImage = br.ReadUInt32();
                long dirs = opt + (info.Is64Bit ? 112 : 96);
                int dirCount = (int)ReadAt(br, fs, dirs - 4);
                var secs = new (uint va, uint vsize, uint raw, uint rawSize)[sections];
                long secTable = opt + optSize;
                for (int i = 0; i < sections; i++)
                {
                    fs.Position = secTable + i * 40 + 8;
                    uint vsize = br.ReadUInt32(), va = br.ReadUInt32(), rawSize = br.ReadUInt32(), raw = br.ReadUInt32();
                    secs[i] = (va, vsize, raw, rawSize);
                }
                long RvaToOffset(uint rva)
                {
                    foreach (var s in secs)
                        if (rva >= s.va && rva < s.va + Math.Max(s.vsize, s.rawSize)) return rva - s.va + s.raw;
                    return -1;
                }
                if (dirCount > 14)
                {
                    fs.Position = dirs + 14 * 8;
                    info.IsManaged = br.ReadUInt32() != 0 && br.ReadUInt32() != 0;
                }
                if (dirCount > 6)
                {
                    fs.Position = dirs + 6 * 8;
                    uint dbgRva = br.ReadUInt32(), dbgSize = br.ReadUInt32();
                    long dbgOff = dbgRva == 0 ? -1 : RvaToOffset(dbgRva);
                    for (int i = 0; dbgOff > 0 && i < dbgSize / 28 && i < 32; i++)
                    {
                        fs.Position = dbgOff + i * 28 + 12;
                        uint type = br.ReadUInt32(), size = br.ReadUInt32();
                        fs.Position += 4;
                        uint ptr = br.ReadUInt32();
                        if (type != 2 || size < 24 || ptr == 0 || ptr + size > fs.Length) continue; // IMAGE_DEBUG_TYPE_CODEVIEW
                        fs.Position = ptr;
                        if (br.ReadUInt32() != 0x53445352) continue; // RSDS
                        info.PdbGuid = new Guid(br.ReadBytes(16));
                        info.PdbAge = br.ReadInt32();
                        var name = br.ReadBytes((int)Math.Min(size - 24, 1024));
                        int len = Array.IndexOf(name, (byte)0);
                        string pdb = Encoding.UTF8.GetString(name, 0, len < 0 ? name.Length : len);
                        info.PdbName = System.IO.Path.GetFileName(pdb.Replace('/', '\\'));
                        break;
                    }
                }
                return info;
            }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
            catch (ArgumentException) { return null; }
            catch (NotSupportedException) { return null; }
        }

        private static uint ReadAt(BinaryReader br, Stream s, long pos)
        {
            s.Position = pos;
            return br.ReadUInt32();
        }
    }
}
