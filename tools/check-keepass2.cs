// Opens databases with KeePass 2 (KeePassLib from KeePass.exe) and checks
// what it reads. Input on stdin, one line per file, as
// core/examples/interop_files.rs prints it:
//
//   <file> TAB <key file or -> TAB same TAB <original>   same content
//   <file> TAB <key file or -> TAB more TAB <original>   one entry more
//   <file> TAB <key file or -> TAB entries TAB <count>   this many entries
//
// Fixture data only. Content is compared but never printed.
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using KeePassLib;
using KeePassLib.Keys;
using KeePassLib.Security;
using KeePassLib.Serialization;

static class CheckKeePass2
{
    const string Password = "sailvault-fixture";

    static PwDatabase Open(string path, string keyFile)
    {
        var key = new CompositeKey();
        key.AddUserKey(new KcpPassword(Password));
        if (keyFile != "-")
            key.AddUserKey(new KcpKeyFile(keyFile));
        var database = new PwDatabase();
        database.Open(IOConnectionInfo.FromPath(path), key, null);
        return database;
    }

    static string Hash(byte[] data)
    {
        using (var sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(data));
    }

    // One "label TAB value" line per fact KeePass 2 read, in a stable order.
    static List<string> Content(PwDatabase database)
    {
        var lines = new List<string>();
        lines.Add("database name\t" + database.Name);
        lines.Add("deleted objects\t" + database.DeletedObjects.UCount);
        foreach (PwGroup group in database.RootGroup.GetGroups(true))
        {
            string id = "group " + group.Uuid.ToHexString();
            lines.Add(id + " name\t" + group.Name);
            lines.Add(id + " parent\t" + group.ParentGroup.Uuid.ToHexString());
        }
        foreach (PwEntry entry in database.RootGroup.GetEntries(true))
        {
            string id = "entry " + entry.Uuid.ToHexString();
            lines.Add(id + " parent\t" + entry.ParentGroup.Uuid.ToHexString());
            lines.Add(id + " modified\t" + entry.LastModificationTime.ToUniversalTime().ToString("s"));
            lines.Add(id + " history\t" + entry.History.UCount);
            lines.Add(id + " tags\t" + string.Join(";", entry.Tags.ToArray()));
            foreach (KeyValuePair<string, ProtectedString> field in entry.Strings)
                lines.Add(id + " field " + field.Key + "\t" + field.Value.ReadString());
            foreach (KeyValuePair<string, ProtectedBinary> binary in entry.Binaries)
                lines.Add(id + " attachment " + binary.Key + "\t" + Hash(binary.Value.ReadData()));
        }
        lines.Sort(StringComparer.Ordinal);
        return lines;
    }

    static string Label(string line)
    {
        return line.Substring(0, line.IndexOf('\t'));
    }

    // The label of the first difference, or null when both are equal.
    static string FirstDifference(List<string> expected, List<string> actual)
    {
        for (int i = 0; i < Math.Min(expected.Count, actual.Count); i++)
            if (expected[i] != actual[i])
                return Label(expected[i]);
        if (expected.Count != actual.Count)
            return "number of facts (" + expected.Count + " and " + actual.Count + ")";
        return null;
    }

    static string Check(string[] parts)
    {
        PwDatabase database = Open(parts[0], parts[1]);
        uint entries = database.RootGroup.GetEntriesCount(true);
        switch (parts[2])
        {
            case "same":
                string difference = FirstDifference(Content(Open(parts[3], parts[1])), Content(database));
                return difference == null ? null : "differs from the original at: " + difference;
            case "more":
                // KeePass 2 writes the custom data it read back on a save.
                if (string.IsNullOrEmpty(database.CustomData.Get("SailVault/Local/QuickUnlock")))
                    return "the quick unlock settings are missing";
                uint before = Open(parts[3], parts[1]).RootGroup.GetEntriesCount(true);
                return entries == before + 1 ? null : entries + " entries, expected " + (before + 1);
            case "entries":
                return entries == uint.Parse(parts[3]) ? null : entries + " entries, expected " + parts[3];
            default:
                return "unknown expectation " + parts[2];
        }
    }

    static int Main()
    {
        Console.WriteLine("KeePass " + typeof(PwDatabase).Assembly.GetName().Version);
        int checkedFiles = 0, failed = 0;
        string line;
        while ((line = Console.In.ReadLine()) != null)
        {
            string[] parts = line.Split('\t');
            if (parts.Length != 4)
                continue;
            string problem;
            try
            {
                problem = Check(parts);
            }
            catch (Exception e)
            {
                problem = e.Message.Replace("\r", "").Replace("\n", " ");
            }
            checkedFiles++;
            if (problem != null)
                failed++;
            Console.WriteLine((problem == null ? "ok    " : "FAIL  ") + Path.GetFileName(parts[0])
                + (problem == null ? "" : "  " + problem));
        }
        if (checkedFiles == 0)
        {
            Console.WriteLine("FAIL  no files to check");
            return 1;
        }
        return failed == 0 ? 0 : 1;
    }
}
