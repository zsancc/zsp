//go:build ignore

// gen-win-rsrc.go 生成 cmd/zsp-win/rsrc_windows_amd64.syso：
// 内嵌多分辨率 PNG 编码 ZSP 品牌图标（16/24/32/48/64/256px）与标准 Win11 清单（ComCtl32 v6 + PerMonitorV2），
// 确保 Windows 文件资源管理器、任务栏、Alt+Tab 与开机自启竞态场景下均自带清晰原生图标，杜绝回退默认空白窗体图标。
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"sort"
)

const appManifestXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.0.0.0" processorArchitecture="amd64" name="ZSP.Client" type="win32"/>
  <description>ZSP Client</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
    </windowsSettings>
  </application>
</assembly>
`

// renderBrandIconPNG 使用 4x4 超采样抗锯齿生成与客户端 DrawBrandEmblem 一致的皇家蓝圆角矩形 + 白色几何 Z 图标。
func renderBrandIconPNG(size int) []byte {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	const ss = 4

	margin := float64(size) * 0.04
	bx0, by0 := margin, margin
	bx1, by1 := float64(size)-margin, float64(size)-margin
	bw, bh := bx1-bx0, by1-by0
	cornerR := bw * 0.24

	// 白色几何 Z 线段（与 win32_api.go DrawColoredEmblem 坐标比例保持完全一致）
	p1x, p1y := bx0+bw*0.29, by0+bh*0.30
	p2x, p2y := bx0+bw*0.71, by0+bh*0.30
	p3x, p3y := bx0+bw*0.29, by0+bh*0.70
	p4x, p4y := bx0+bw*0.71, by0+bh*0.70
	halfStroke := math.Max(1.1, bw*0.118/2.0)

	distSeg := func(px, py, ax, ay, bx, by float64) float64 {
		dx, dy := bx-ax, by-ay
		l2 := dx*dx + dy*dy
		if l2 == 0 {
			return math.Hypot(px-ax, py-ay)
		}
		t := ((px-ax)*dx + (py-ay)*dy) / l2
		if t < 0 {
			t = 0
		} else if t > 1 {
			t = 1
		}
		return math.Hypot(px-(ax+t*dx), py-(ay+t*dy))
	}

	sdRoundRect := func(px, py float64) float64 {
		cx := (bx0 + bx1) / 2
		cy := (by0 + by1) / 2
		hx := bw/2 - cornerR
		hy := bh/2 - cornerR
		qx := math.Abs(px-cx) - hx
		qy := math.Abs(py-cy) - hy
		out := math.Hypot(math.Max(qx, 0), math.Max(qy, 0))
		in := math.Min(math.Max(qx, qy), 0)
		return out + in - cornerR
	}

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var rSum, gSum, bSum, aSum float64
			for sy := 0; sy < ss; sy++ {
				py := float64(y) + (float64(sy)+0.5)/float64(ss)
				for sx := 0; sx < ss; sx++ {
					px := float64(x) + (float64(sx)+0.5)/float64(ss)
					if sdRoundRect(px, py) > 0 {
						continue
					}
					t := (py - by0) / bh
					if t < 0 {
						t = 0
					} else if t > 1 {
						t = 1
					}
					// #3B82F6 (59,130,246) -> #1D4ED8 (29,78,216)
					cr := 59.0*(1-t) + 29.0*t
					cg := 130.0*(1-t) + 78.0*t
					cb := 246.0*(1-t) + 216.0*t

					d1 := distSeg(px, py, p1x, p1y, p2x, p2y)
					d2 := distSeg(px, py, p2x, p2y, p3x, p3y)
					d3 := distSeg(px, py, p3x, p3y, p4x, p4y)
					dMin := math.Min(d1, math.Min(d2, d3))
					if dMin <= halfStroke {
						cr, cg, cb = 255, 255, 255
					}
					rSum += cr
					gSum += cg
					bSum += cb
					aSum += 1.0
				}
			}
			n := float64(ss * ss)
			if aSum > 0 {
				img.SetNRGBA(x, y, color.NRGBA{
					R: uint8(math.Round(rSum / aSum)),
					G: uint8(math.Round(gSum / aSum)),
					B: uint8(math.Round(bSum / aSum)),
					A: uint8(math.Round(aSum / n * 255.0)),
				})
			}
		}
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

type resEntry struct {
	resType uint32
	resID   uint32
	langID  uint32
	data    []byte
}

func buildGroupIconData(sizes []int, pngs [][]byte) []byte {
	var buf bytes.Buffer
	// GRPICONDIR: Reserved(0), Type(1=icon), Count
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(sizes)))
	for i, sz := range sizes {
		w := uint8(sz)
		h := uint8(sz)
		if sz >= 256 {
			w, h = 0, 0
		}
		// GRPICONDIRENTRY (14 bytes)
		buf.WriteByte(w)
		buf.WriteByte(h)
		buf.WriteByte(0) // bColorCount
		buf.WriteByte(0) // bReserved
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1))            // wPlanes
		_ = binary.Write(&buf, binary.LittleEndian, uint16(32))           // wBitCount
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(pngs[i]))) // dwBytesInRes
		_ = binary.Write(&buf, binary.LittleEndian, uint16(i+1))          // nID (matches RT_ICON ID)
	}
	return buf.Bytes()
}

// buildCOFFResourceSYSO 按 PE/COFF amd64 标准构造 .rsrc 目标文件，供 Go 链接器直接嵌入 PE 资源段。
func buildCOFFResourceSYSO(entries []resEntry) []byte {
	// 按 type -> id -> lang 升序排列（Windows 资源目录二分查找强制要求 ID 升序）
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].resType != entries[j].resType {
			return entries[i].resType < entries[j].resType
		}
		if entries[i].resID != entries[j].resID {
			return entries[i].resID < entries[j].resID
		}
		return entries[i].langID < entries[j].langID
	})

	type langNode struct {
		langID uint32
		data   []byte
	}
	type idNode struct {
		resID uint32
		langs []langNode
	}
	type typeNode struct {
		resType uint32
		ids     []idNode
	}

	var types []typeNode
	for _, e := range entries {
		if len(types) == 0 || types[len(types)-1].resType != e.resType {
			types = append(types, typeNode{resType: e.resType})
		}
		tn := &types[len(types)-1]
		if len(tn.ids) == 0 || tn.ids[len(tn.ids)-1].resID != e.resID {
			tn.ids = append(tn.ids, idNode{resID: e.resID})
		}
		idn := &tn.ids[len(tn.ids)-1]
		idn.langs = append(idn.langs, langNode{langID: e.langID, data: e.data})
	}

	// 计算各层级目录与数据项在 .rsrc 内的精确偏移
	const dirHdrSize = 16
	const dirEntrySize = 8
	const dataEntrySize = 16

	rootSize := dirHdrSize + len(types)*dirEntrySize
	typeDirOffsets := make([]uint32, len(types))
	cur := uint32(rootSize)
	for i, tn := range types {
		typeDirOffsets[i] = cur
		cur += uint32(dirHdrSize + len(tn.ids)*dirEntrySize)
	}
	idDirOffsets := make([][]uint32, len(types))
	for i, tn := range types {
		idDirOffsets[i] = make([]uint32, len(tn.ids))
		for j, idn := range tn.ids {
			idDirOffsets[i][j] = cur
			cur += uint32(dirHdrSize + len(idn.langs)*dirEntrySize)
		}
	}
	dataEntryOffsets := make([][][]uint32, len(types))
	var relocOffsets []uint32
	for i, tn := range types {
		dataEntryOffsets[i] = make([][]uint32, len(tn.ids))
		for j, idn := range tn.ids {
			dataEntryOffsets[i][j] = make([]uint32, len(idn.langs))
			for k := range idn.langs {
				dataEntryOffsets[i][j][k] = cur
				relocOffsets = append(relocOffsets, cur) // OffsetToData 位于 IMAGE_RESOURCE_DATA_ENTRY 偏移 0
				cur += dataEntrySize
			}
		}
	}
	// 4 字节对齐 payload
	align4 := func(v uint32) uint32 { return (v + 3) &^ 3 }
	cur = align4(cur)
	payloadOffsets := make([][][]uint32, len(types))
	for i, tn := range types {
		payloadOffsets[i] = make([][]uint32, len(tn.ids))
		for j, idn := range tn.ids {
			payloadOffsets[i][j] = make([]uint32, len(idn.langs))
			for k, ln := range idn.langs {
				payloadOffsets[i][j][k] = cur
				cur = align4(cur + uint32(len(ln.data)))
			}
		}
	}
	totalRsrcSize := cur

	// 构造 .rsrc 字节流
	rsrc := make([]byte, totalRsrcSize)
	putDir := func(off uint32, idCount uint16) {
		binary.LittleEndian.PutUint16(rsrc[off+12:], 0)       // NumberOfNamedEntries
		binary.LittleEndian.PutUint16(rsrc[off+14:], idCount) // NumberOfIdEntries
	}
	putDirEntry := func(off uint32, id uint32, target uint32, isSubDir bool) {
		binary.LittleEndian.PutUint32(rsrc[off:], id)
		val := target
		if isSubDir {
			val |= 0x80000000
		}
		binary.LittleEndian.PutUint32(rsrc[off+4:], val)
	}

	// Level 1: Root -> Types
	putDir(0, uint16(len(types)))
	for i, tn := range types {
		putDirEntry(uint32(dirHdrSize+i*dirEntrySize), tn.resType, typeDirOffsets[i], true)
	}
	// Level 2: Type -> IDs
	for i, tn := range types {
		base := typeDirOffsets[i]
		putDir(base, uint16(len(tn.ids)))
		for j, idn := range tn.ids {
			putDirEntry(base+uint32(dirHdrSize+j*dirEntrySize), idn.resID, idDirOffsets[i][j], true)
		}
	}
	// Level 3: ID -> Langs
	for i, tn := range types {
		for j, idn := range tn.ids {
			base := idDirOffsets[i][j]
			putDir(base, uint16(len(idn.langs)))
			for k, ln := range idn.langs {
				putDirEntry(base+uint32(dirHdrSize+k*dirEntrySize), ln.langID, dataEntryOffsets[i][j][k], false)
			}
		}
	}
	// Data entries & payloads
	for i, tn := range types {
		for j, idn := range tn.ids {
			for k, ln := range idn.langs {
				deOff := dataEntryOffsets[i][j][k]
				pOff := payloadOffsets[i][j][k]
				binary.LittleEndian.PutUint32(rsrc[deOff+0:], pOff)
				binary.LittleEndian.PutUint32(rsrc[deOff+4:], uint32(len(ln.data)))
				binary.LittleEndian.PutUint32(rsrc[deOff+8:], 0) // CodePage
				binary.LittleEndian.PutUint32(rsrc[deOff+12:], 0)
				copy(rsrc[pOff:], ln.data)
			}
		}
	}

	// 封装为 amd64 COFF .syso（Header 20 + SectionHeader 40 + rsrc + Relocs + SymbolTable 18 + StringTable 4）
	const coffHdrSize = 20
	const secHdrSize = 40
	rawDataPtr := uint32(coffHdrSize + secHdrSize)
	relocPtr := rawDataPtr + uint32(len(rsrc))
	symTabPtr := relocPtr + uint32(len(relocOffsets)*10)

	var out bytes.Buffer
	// IMAGE_FILE_HEADER
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x8664))     // Machine = AMD64
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))          // NumberOfSections
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))          // TimeDateStamp
	_ = binary.Write(&out, binary.LittleEndian, symTabPtr)          // PointerToSymbolTable
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))          // NumberOfSymbols
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))          // SizeOfOptionalHeader
	_ = binary.Write(&out, binary.LittleEndian, uint16(0x0004))     // Characteristics (LINE_NUMS_STRIPPED)

	// IMAGE_SECTION_HEADER (.rsrc)
	var secName [8]byte
	copy(secName[:], ".rsrc")
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(rsrc)))           // VirtualSize
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))                   // VirtualAddress
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(rsrc)))           // SizeOfRawData
	_ = binary.Write(&out, binary.LittleEndian, rawDataPtr)                  // PointerToRawData
	_ = binary.Write(&out, binary.LittleEndian, relocPtr)                    // PointerToRelocations
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))                   // PointerToLinenumbers
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(relocOffsets)))   // NumberOfRelocations
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))                   // NumberOfLinenumbers
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x40000040))          // IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ

	// Section raw data
	out.Write(rsrc)

	// Relocations (IMAGE_REL_AMD64_ADDR32NB = 0x0003)
	for _, rOff := range relocOffsets {
		_ = binary.Write(&out, binary.LittleEndian, rOff)
		_ = binary.Write(&out, binary.LittleEndian, uint32(0))    // SymbolTableIndex = 0 (.rsrc)
		_ = binary.Write(&out, binary.LittleEndian, uint16(0x03)) // IMAGE_REL_AMD64_ADDR32NB
	}

	// Symbol table (1 static section symbol for ".rsrc")
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // Value
	_ = binary.Write(&out, binary.LittleEndian, int16(1))  // SectionNumber (1-based)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0)) // Type
	out.WriteByte(3)                                       // StorageClass = IMAGE_SYM_CLASS_STATIC
	out.WriteByte(0)                                       // NumberOfAuxSymbols

	// String table (4-byte size = 4, empty)
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))

	return out.Bytes()
}

func main() {
	sizes := []int{16, 24, 32, 48, 64, 256}
	pngs := make([][]byte, len(sizes))
	var entries []resEntry
	for i, sz := range sizes {
		pngs[i] = renderBrandIconPNG(sz)
		entries = append(entries, resEntry{
			resType: 3, // RT_ICON
			resID:   uint32(i + 1),
			langID:  0x0409,
			data:    pngs[i],
		})
	}
	entries = append(entries, resEntry{
		resType: 14, // RT_GROUP_ICON
		resID:   1,
		langID:  0x0409,
		data:    buildGroupIconData(sizes, pngs),
	})
	entries = append(entries, resEntry{
		resType: 24, // RT_MANIFEST
		resID:   1,
		langID:  0x0409,
		data:    []byte(appManifestXML),
	})

	syso := buildCOFFResourceSYSO(entries)
	outPath := filepath.Join("cmd", "zsp-win", "rsrc_windows_amd64.syso")
	if err := os.WriteFile(outPath, syso, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write %s failed: %v\n", outPath, err)
		os.Exit(1)
	}
	fmt.Printf("Generated %s (%d bytes, %d icon sizes + Win11 manifest)\n", outPath, len(syso), len(sizes))
}
