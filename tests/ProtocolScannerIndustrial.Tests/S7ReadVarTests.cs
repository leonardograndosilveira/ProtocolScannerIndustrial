using ProtocolScannerIndustrial.Probes;
using Xunit;

namespace ProtocolScannerIndustrial.Tests;

public sealed class S7ReadVarTests
{
    [Fact]
    public void Request_matches_the_wireshark_s7any_layout()
    {
        // DB1.DBB16, 4 bytes: address = 16 * 8 = 0x000080; TPKT length 4 + 3 + 10 + 2 + 12 = 31.
        var frame = S7ReadVar.BuildRequest([new S7ReadItem(S7Area.DataBlock, 1, 16, 4)], pduRef: 1);

        Assert.Equal("0300001F" + "02F080" + "32010000" + "0001" + "000E" + "0000" + "0401" + "120A1002" + "0004" + "0001" + "84" + "000080",
            Convert.ToHexString(frame));
    }

    [Fact]
    public void Reply_items_skip_the_fill_byte_after_odd_data_and_keep_error_codes()
    {
        var frame = Convert.FromHexString(
            "0300002702F080" + "320300000007" + "0002" + "0012" + "0000" + "0403"
            + "FF040018AABBCC00" + "0A000000" + "FF040010DDEE");

        var results = S7ReadVar.ParseResponse(frame, pduRef: 7, itemCount: 3);

        Assert.Equal("AABBCC", Convert.ToHexString(results[0].Data));
        Assert.Equal(S7ReadVar.ObjectDoesNotExist, results[1].ReturnCode);
        Assert.Equal("DDEE", Convert.ToHexString(results[2].Data));
    }

    [Fact]
    public void Reply_for_another_pdu_reference_is_rejected()
    {
        var frame = Convert.FromHexString("0300001A02F080" + "320300000009" + "0002" + "0005" + "0000" + "0401" + "FF040008AA");

        var error = Assert.Throws<InvalidDataException>(() => S7ReadVar.ParseResponse(frame, pduRef: 8, itemCount: 1));
        Assert.Contains("reference 9, expected 8", error.Message);
    }

    [Fact]
    public void Header_error_is_reported_with_its_class()
    {
        var frame = Convert.FromHexString("0300001302F080" + "320300000001" + "0000" + "0000" + "8500");

        var error = Assert.Throws<InvalidDataException>(() => S7ReadVar.ParseResponse(frame, pduRef: 1, itemCount: 1));
        Assert.Contains("class 0x85", error.Message);
    }

    [Fact]
    public void Three_64_byte_items_fit_a_240_byte_pdu_and_a_fourth_starts_a_new_request()
    {
        var items = Enumerable.Range(1, 4).Select(db => new S7ReadItem(S7Area.DataBlock, db, 0, 64));

        Assert.Equal([3, 1], S7ReadVar.Pack(items, 240).Select(r => r.Count));
    }

    [Fact]
    public void Item_larger_than_the_pdu_allows_fails_with_the_limit()
    {
        var error = Assert.Throws<ArgumentException>(() => S7ReadVar.Pack([new S7ReadItem(S7Area.Merkers, 0, 0, 300)], 240));

        Assert.Contains("at most 222", error.Message);
    }

    [Theory]
    [InlineData(0x41C80000u, true)]  // 25.0
    [InlineData(0xC2C80000u, true)]  // -100.0
    [InlineData(0x00C80000u, false)] // INT 200 then 0: a tiny denormal-range float
    [InlineData(0x0A3C0000u, false)] // INT 2620 then 0: about 9e-33
    [InlineData(0x00000000u, false)]
    public void Real_reading_is_shown_only_for_plausible_values(uint raw, bool expected)
    {
        Assert.Equal(expected, S7MemoryReport.IsPlausibleReal(raw, out _));
    }

    [Fact]
    public void Zero_words_are_listed_when_non_zero_only_is_off()
    {
        var snapshot = Snapshot(new S7MemoryBlock(S7Area.DataBlock, 2, 0, new byte[5]));

        var rows = S7MemoryReport.Build(snapshot, null, nonZeroOnly: false);

        Assert.Equal(["DB2.DBW0", "DB2.DBW2", "DB2.DBB4"], rows.Select(r => r.Address));
        Assert.Empty(S7MemoryReport.Build(snapshot, null, nonZeroOnly: true));
    }

    [Fact]
    public void Csv_keeps_raw_hex_and_quotes_fields_with_commas()
    {
        var csv = S7MemoryReport.ToCsv([new S7ValueRow("IB0", "18", "24", "I0.3, I0.4")]);

        Assert.Equal("Address,Hex,INT,REAL or bits,Was\nIB0,18,24,\"I0.3, I0.4\",\n", csv);
    }

    internal static S7MemorySnapshot Snapshot(params S7MemoryBlock[] blocks) =>
        new(blocks, [], 0, [], 0, TimeSpan.Zero, 240);
}
