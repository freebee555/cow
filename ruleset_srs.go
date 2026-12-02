package main

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	srsPrefixLabel = byte('\r')
	srsRootLabel   = byte('\n')

	srsRuleTypeDefault = byte(0x00)
	srsRuleTypeLogical = byte(0x01)

	srsLogicalAnd = byte(0x00)
	srsLogicalOr  = byte(0x01)

	srsItemQueryType            = byte(0x00)
	srsItemNetwork              = byte(0x01)
	srsItemDomain               = byte(0x02)
	srsItemDomainKeyword        = byte(0x03)
	srsItemDomainRegex          = byte(0x04)
	srsItemSourceIPCIDR         = byte(0x05)
	srsItemIPCIDR               = byte(0x06)
	srsItemSourcePort           = byte(0x07)
	srsItemSourcePortRange      = byte(0x08)
	srsItemPort                 = byte(0x09)
	srsItemPortRange            = byte(0x0A)
	srsItemProcessName          = byte(0x0B)
	srsItemProcessPath          = byte(0x0C)
	srsItemPackageName          = byte(0x0D)
	srsItemWIFISSID             = byte(0x0E)
	srsItemWIFIBSSID            = byte(0x0F)
	srsItemAdGuardDomain        = byte(0x10)
	srsItemProcessPathRegex     = byte(0x11)
	srsItemNetworkType          = byte(0x12)
	srsItemNetworkIsExpensive   = byte(0x13)
	srsItemNetworkIsConstrained = byte(0x14)
	srsItemFinal                = byte(0xFF)

	srsMaxDecompressedBytes = 64 << 20
	srsMaxCollectionLen     = 4_000_000
	srsMaxRuleDepth         = 32
	srsMaxTotalRules        = 200_000
	srsMaxTotalAllocBytes   = 64 << 20
)

type srsReader struct {
	r          io.ByteReader
	b          io.Reader
	totalRules int
	allocBytes int64
}

func newSRSReader(r io.Reader) *srsReader {
	br := bufio.NewReaderSize(r, 16*1024)
	return &srsReader{r: br, b: br}
}

func (sr *srsReader) chargeBytes(n int64) error {
	if n < 0 || n > srsMaxTotalAllocBytes || sr.allocBytes+n > srsMaxTotalAllocBytes {
		return fmt.Errorf("SRS allocation budget exceeded (%d bytes)", srsMaxTotalAllocBytes)
	}
	sr.allocBytes += n
	return nil
}

func (sr *srsReader) chargeRule() error {
	sr.totalRules++
	if sr.totalRules > srsMaxTotalRules {
		return fmt.Errorf("SRS total rule count exceeded limit (%d)", srsMaxTotalRules)
	}
	return nil
}

func (sr *srsReader) ReadByte() (byte, error) {
	return sr.r.ReadByte()
}

func (sr *srsReader) ReadFull(p []byte) error {
	_, err := io.ReadFull(sr.b, p)
	return err
}

func (sr *srsReader) ReadUvarint() (uint64, error) {
	return binary.ReadUvarint(sr.r)
}

func (sr *srsReader) ReadUint16BE() (uint16, error) {
	var buf [2]byte
	if err := sr.ReadFull(buf[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(buf[:]), nil
}

func (sr *srsReader) ReadUint64BE() (uint64, error) {
	var buf [8]byte
	if err := sr.ReadFull(buf[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(buf[:]), nil
}

func (sr *srsReader) ReadBool() (bool, error) {
	v, err := sr.ReadByte()
	if err != nil {
		return false, err
	}
	return v != 0, nil
}

func (sr *srsReader) ReadVarBytes(maxLen uint64) ([]byte, error) {
	n, err := sr.ReadUvarint()
	if err != nil {
		return nil, err
	}
	if n > maxLen {
		return nil, fmt.Errorf("srs byte slice too large: %d", n)
	}
	if n == 0 {
		return nil, nil
	}
	if err := sr.chargeBytes(int64(n)); err != nil {
		return nil, err
	}
	buf := make([]byte, n)
	if err := sr.ReadFull(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func (sr *srsReader) ReadVarString() (string, error) {
	b, err := sr.ReadVarBytes(1 << 20)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (sr *srsReader) ReadStringSlice() ([]string, error) {
	n, err := sr.ReadUvarint()
	if err != nil {
		return nil, err
	}
	if n > srsMaxCollectionLen {
		return nil, fmt.Errorf("srs string slice too large: %d", n)
	}
	if err := sr.chargeBytes(int64(n) * 16); err != nil {
		return nil, err
	}
	out := make([]string, n)
	for i := uint64(0); i < n; i++ {
		s, err := sr.ReadVarString()
		if err != nil {
			return nil, err
		}
		out[i] = s
	}
	return out, nil
}

func (sr *srsReader) ReadUint16Slice() ([]uint16, error) {
	n, err := sr.ReadUvarint()
	if err != nil {
		return nil, err
	}
	if n > srsMaxCollectionLen {
		return nil, fmt.Errorf("srs uint16 slice too large: %d", n)
	}
	if err := sr.chargeBytes(int64(n) * 2); err != nil {
		return nil, err
	}
	out := make([]uint16, n)
	for i := uint64(0); i < n; i++ {
		v, err := sr.ReadUint16BE()
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

func (sr *srsReader) ReadUint64Slice() ([]uint64, error) {
	n, err := sr.ReadUvarint()
	if err != nil {
		return nil, err
	}
	if n > srsMaxCollectionLen {
		return nil, fmt.Errorf("srs uint64 slice too large: %d", n)
	}
	if err := sr.chargeBytes(int64(n) * 8); err != nil {
		return nil, err
	}
	out := make([]uint64, n)
	for i := uint64(0); i < n; i++ {
		v, err := sr.ReadUint64BE()
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

func (sr *srsReader) ReadUint8Slice() ([]uint8, error) {
	return sr.ReadVarBytes(srsMaxCollectionLen)
}

// srsDomainMatcher decodes and evaluates SagerNet sing/common/domain succinct tries.
type srsDomainMatcher struct {
	leaves      []uint64
	labelBitmap []uint64
	labels      []byte
	nodeStarts  []uint32
	hasWildcard bool
}

func buildSRSNodeStarts(labelBitmap []uint64, labelsLen int) []uint32 {
	if len(labelBitmap) == 0 {
		return nil
	}
	totalBits := len(labelBitmap) * 64
	starts := make([]uint32, 1, 64)
	starts[0] = 0
	zerosSeen := 0
	for bit := 0; bit < totalBits; bit++ {
		isOne := (labelBitmap[bit>>6] & (uint64(1) << uint(bit&63))) != 0
		if isOne {
			starts = append(starts, uint32(bit+1))
			if zerosSeen >= labelsLen {
				// Past the final zero edge; avoid inflating trailing zero-padded bitmap words
				// while preserving enough separators for every existing node (len(labels) + 1).
				if len(starts) > labelsLen+1 {
					break
				}
			}
		} else {
			zerosSeen++
		}
	}
	return starts
}

func readSRSDomainMatcher(sr *srsReader) (*srsDomainMatcher, error) {
	ver, err := sr.ReadByte()
	if err != nil {
		return nil, err
	}
	if ver != 0 && ver != 1 {
		return nil, fmt.Errorf("unsupported domain matcher version: %d", ver)
	}
	leaves, err := sr.ReadUint64Slice()
	if err != nil {
		return nil, err
	}
	labelBitmap, err := sr.ReadUint64Slice()
	if err != nil {
		return nil, err
	}
	labels, err := sr.ReadVarBytes(srsMaxCollectionLen * 4)
	if err != nil {
		return nil, err
	}
	if err := sr.chargeBytes(int64(len(labels)+1) * 4); err != nil {
		return nil, err
	}
	return &srsDomainMatcher{
		leaves:      leaves,
		labelBitmap: labelBitmap,
		labels:      labels,
		nodeStarts:  buildSRSNodeStarts(labelBitmap, len(labels)),
		hasWildcard: bytes.IndexByte(labels, '*') >= 0,
	}, nil
}

func (m *srsDomainMatcher) nodeEdges(node int) (int, int) {
	if m == nil || node+1 >= len(m.nodeStarts) {
		return 0, 0
	}
	startBit := int(m.nodeStarts[node])
	endBit := int(m.nodeStarts[node+1]) - 1
	labelStart := startBit - node
	labelEnd := labelStart + (endBit - startBit)
	if labelStart < 0 || labelEnd < labelStart || labelEnd > len(m.labels) {
		return 0, 0
	}
	return labelStart, labelEnd
}

func (m *srsDomainMatcher) findChild(node int, ch byte) (int, bool) {
	lo, hi := m.nodeEdges(node)
	if lo >= hi {
		return 0, false
	}
	// Outgoing edge labels for each node are stored sorted in ascending byte order.
	l, r := lo, hi-1
	for l <= r {
		mid := (l + r) / 2
		c := m.labels[mid]
		if c == ch {
			return mid + 1, true
		}
		if c < ch {
			l = mid + 1
		} else {
			r = mid - 1
		}
	}
	return 0, false
}

func (m *srsDomainMatcher) isLeaf(node int) bool {
	if m == nil || node < 0 || (node>>6) >= len(m.leaves) {
		return false
	}
	return (m.leaves[node>>6] & (uint64(1) << uint(node&63))) != 0
}

// Len returns the number of compiled domain / domain_suffix keys stored in the trie.
func (m *srsDomainMatcher) Len() int {
	if m == nil {
		return 0
	}
	n := 0
	for _, w := range m.leaves {
		n += bits.OnesCount64(w)
	}
	return n
}

func reverseASCIIBytes(s string) []byte {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		b[len(s)-1-i] = s[i]
	}
	return b
}

func (m *srsDomainMatcher) Match(domain string) bool {
	if m == nil || len(m.labels) == 0 && !m.isLeaf(0) {
		return false
	}
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return false
	}
	rev := reverseASCIIBytes(domain)
	if m.hasWildcard {
		return m.matchWildcard(rev)
	}
	node := 0
	for i := 0; i < len(rev); i++ {
		if _, ok := m.findChild(node, srsPrefixLabel); ok {
			return true
		}
		if i > 0 && rev[i-1] == '.' {
			if _, ok := m.findChild(node, srsRootLabel); ok {
				return true
			}
		}
		if rev[i] == '.' {
			if _, ok := m.findChild(node, srsRootLabel); ok {
				return true
			}
		}
		next, ok := m.findChild(node, rev[i])
		if !ok {
			return false
		}
		node = next
	}
	if m.isLeaf(node) {
		return true
	}
	_, ok := m.findChild(node, srsRootLabel)
	return ok
}

type wildcardState struct {
	node int
	idx  int
}

func (m *srsDomainMatcher) matchWildcard(rev []byte) bool {
	steps := 0
	var visited map[wildcardState]struct{}

	var dfs func(node, idx int) bool
	dfs = func(node, idx int) bool {
		steps++
		if steps > 64 {
			if visited == nil {
				visited = make(map[wildcardState]struct{}, 64)
			}
			st := wildcardState{node: node, idx: idx}
			if _, seen := visited[st]; seen {
				return false
			}
			visited[st] = struct{}{}
		}

		if idx == len(rev) {
			if m.isLeaf(node) {
				return true
			}
			if _, ok := m.findChild(node, srsRootLabel); ok {
				return true
			}
			if _, ok := m.findChild(node, srsPrefixLabel); ok {
				return true
			}
			if starNode, ok := m.findChild(node, '*'); ok {
				if dfs(starNode, idx) {
					return true
				}
			}
			return false
		}

		if _, ok := m.findChild(node, srsPrefixLabel); ok {
			return true
		}
		if idx > 0 && rev[idx-1] == '.' {
			if _, ok := m.findChild(node, srsRootLabel); ok {
				return true
			}
		}
		if rev[idx] == '.' {
			if _, ok := m.findChild(node, srsRootLabel); ok {
				return true
			}
		}

		if next, ok := m.findChild(node, rev[idx]); ok {
			if dfs(next, idx+1) {
				return true
			}
		}
		if starNode, ok := m.findChild(node, '*'); ok {
			for nextIdx := idx; nextIdx <= len(rev); nextIdx++ {
				if dfs(starNode, nextIdx) {
					return true
				}
			}
		}
		return false
	}

	return dfs(0, 0)
}

// buildSRSDomainMatcher compiles exact domains and domain suffixes into the
// succinct trie representation used by SagerNet domain.Matcher.
func buildSRSDomainMatcher(domains, suffixes []string) *srsDomainMatcher {
	seen := make(map[string]struct{}, len(domains)+len(suffixes)*2)
	keys := make([]string, 0, len(domains)+len(suffixes)*2)

	addKey := func(k string) {
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		keys = append(keys, k)
	}

	for _, d := range domains {
		d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if d == "" {
			continue
		}
		addKey(string(reverseASCIIBytes(d)))
	}
	for _, s := range suffixes {
		s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, ".") {
			addKey(string(reverseASCIIBytes(string(srsPrefixLabel) + s)))
		} else {
			addKey(string(reverseASCIIBytes(string(srsRootLabel) + s)))
		}
	}

	if len(keys) == 0 {
		return &srsDomainMatcher{}
	}
	sort.Strings(keys)

	type trieNode struct {
		edges []byte
		child []*trieNode
		leaf  bool
	}
	root := &trieNode{}
	for _, k := range keys {
		cur := root
		for i := 0; i < len(k); i++ {
			b := k[i]
			if len(cur.edges) > 0 && cur.edges[len(cur.edges)-1] == b {
				cur = cur.child[len(cur.child)-1]
				continue
			}
			// Keys are sorted so new characters append strictly in ascending order.
			next := &trieNode{}
			cur.edges = append(cur.edges, b)
			cur.child = append(cur.child, next)
			cur = next
		}
		cur.leaf = true
	}

	// BFS flatten into succinct bitmap arrays.
	queue := []*trieNode{root}
	var leaves []uint64
	var labelBitmap []uint64
	var labels []byte

	setBit := func(bm *[]uint64, idx int) {
		word := idx >> 6
		for len(*bm) <= word {
			*bm = append(*bm, 0)
		}
		(*bm)[word] |= uint64(1) << uint(idx&63)
	}
	ensureWord := func(bm *[]uint64, idx int) {
		word := idx >> 6
		for len(*bm) <= word {
			*bm = append(*bm, 0)
		}
	}

	bmBit := 0
	for nodeID := 0; nodeID < len(queue); nodeID++ {
		n := queue[nodeID]
		if n.leaf {
			setBit(&leaves, nodeID)
		} else {
			ensureWord(&leaves, nodeID)
		}
		for i, ch := range n.edges {
			ensureWord(&labelBitmap, bmBit)
			bmBit++
			labels = append(labels, ch)
			queue = append(queue, n.child[i])
		}
		setBit(&labelBitmap, bmBit)
		bmBit++
	}

	return &srsDomainMatcher{
		leaves:      leaves,
		labelBitmap: labelBitmap,
		labels:      labels,
		nodeStarts:  buildSRSNodeStarts(labelBitmap, len(labels)),
		hasWildcard: bytes.IndexByte(labels, '*') >= 0,
	}
}

func writeUvarint(w io.Writer, v uint64) error {
	var buf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(buf[:], v)
	_, err := w.Write(buf[:n])
	return err
}

func writeSRSDomainMatcher(w io.Writer, m *srsDomainMatcher) error {
	if _, err := w.Write([]byte{0}); err != nil {
		return err
	}
	if err := writeUvarint(w, uint64(len(m.leaves))); err != nil {
		return err
	}
	var b8 [8]byte
	for _, v := range m.leaves {
		binary.BigEndian.PutUint64(b8[:], v)
		if _, err := w.Write(b8[:]); err != nil {
			return err
		}
	}
	if err := writeUvarint(w, uint64(len(m.labelBitmap))); err != nil {
		return err
	}
	for _, v := range m.labelBitmap {
		binary.BigEndian.PutUint64(b8[:], v)
		if _, err := w.Write(b8[:]); err != nil {
			return err
		}
	}
	if err := writeUvarint(w, uint64(len(m.labels))); err != nil {
		return err
	}
	_, err := w.Write(m.labels)
	return err
}

type ipAddrRange struct {
	from netip.Addr
	to   netip.Addr
}

func parseCIDRToRange(s string) (ipAddrRange, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return ipAddrRange{}, err
		}
		addr = addr.Unmap()
		return ipAddrRange{from: addr, to: addr}, nil
	}
	prefix, err := netip.ParsePrefix(s)
	if err != nil {
		return ipAddrRange{}, err
	}
	prefix = prefix.Masked()
	from := prefix.Addr().Unmap()
	to := prefixLastAddr(prefix).Unmap()
	return ipAddrRange{from: from, to: to}, nil
}

func prefixLastAddr(p netip.Prefix) netip.Addr {
	addr := p.Addr()
	if addr.Is4() {
		b := addr.As4()
		hostBits := 32 - p.Bits()
		v := binary.BigEndian.Uint32(b[:])
		if hostBits == 32 {
			v = 0xffffffff
		} else if hostBits > 0 {
			v |= (uint32(1) << uint(hostBits)) - 1
		}
		binary.BigEndian.PutUint32(b[:], v)
		return netip.AddrFrom4(b)
	}
	b := addr.As16()
	hostBits := 128 - p.Bits()
	for idx := 15; idx >= 0 && hostBits > 0; idx-- {
		if hostBits >= 8 {
			b[idx] = 0xff
			hostBits -= 8
		} else {
			b[idx] |= byte((1 << uint(hostBits)) - 1)
			hostBits = 0
		}
	}
	return netip.AddrFrom16(b)
}

func normalizeIPRanges(in []ipAddrRange) []ipAddrRange {
	if len(in) == 0 {
		return nil
	}
	cp := make([]ipAddrRange, 0, len(in))
	for _, r := range in {
		if !r.from.IsValid() || !r.to.IsValid() {
			continue
		}
		from, to := r.from.Unmap(), r.to.Unmap()
		if from.Is4() != to.Is4() {
			continue
		}
		if to.Less(from) {
			from, to = to, from
		}
		cp = append(cp, ipAddrRange{from: from, to: to})
	}
	if len(cp) == 0 {
		return nil
	}
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].from.Is4() != cp[j].from.Is4() {
			return cp[i].from.Is4()
		}
		if c := cp[i].from.Compare(cp[j].from); c != 0 {
			return c < 0
		}
		return cp[i].to.Compare(cp[j].to) < 0
	})
	merged := make([]ipAddrRange, 0, len(cp))
	for _, cur := range cp {
		if len(merged) == 0 {
			merged = append(merged, cur)
			continue
		}
		last := &merged[len(merged)-1]
		if last.from.Is4() != cur.from.Is4() {
			merged = append(merged, cur)
			continue
		}
		nextAfterLast := last.to.Next()
		if cur.from.Compare(last.to) <= 0 || (nextAfterLast.IsValid() && cur.from.Compare(nextAfterLast) <= 0) {
			if last.to.Less(cur.to) {
				last.to = cur.to
			}
			continue
		}
		merged = append(merged, cur)
	}
	return merged
}

func ipRangesContain(ranges []ipAddrRange, addr netip.Addr) bool {
	if len(ranges) == 0 || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	idx := sort.Search(len(ranges), func(i int) bool {
		if ranges[i].from.Is4() != addr.Is4() {
			return !ranges[i].from.Is4()
		}
		return addr.Less(ranges[i].from)
	}) - 1
	if idx < 0 {
		return false
	}
	r := ranges[idx]
	return r.from.Is4() == addr.Is4() && addr.Compare(r.from) >= 0 && addr.Compare(r.to) <= 0
}

func readSRSIPSet(sr *srsReader) ([]ipAddrRange, error) {
	ver, err := sr.ReadByte()
	if err != nil {
		return nil, err
	}
	if ver != 1 {
		return nil, fmt.Errorf("unsupported SRS IPSet version: %d", ver)
	}
	count, err := sr.ReadUint64BE()
	if err != nil {
		return nil, err
	}
	if count > srsMaxCollectionLen {
		return nil, fmt.Errorf("SRS IPSet range count too large: %d", count)
	}
	if err := sr.chargeBytes(int64(count) * 48); err != nil {
		return nil, err
	}
	out := make([]ipAddrRange, 0, count)
	for i := uint64(0); i < count; i++ {
		fromBytes, err := sr.ReadVarBytes(16)
		if err != nil {
			return nil, err
		}
		toBytes, err := sr.ReadVarBytes(16)
		if err != nil {
			return nil, err
		}
		from, ok1 := netip.AddrFromSlice(fromBytes)
		to, ok2 := netip.AddrFromSlice(toBytes)
		if !ok1 || !ok2 {
			return nil, errors.New("invalid IP address bytes in SRS IPSet")
		}
		out = append(out, ipAddrRange{from: from.Unmap(), to: to.Unmap()})
	}
	return normalizeIPRanges(out), nil
}

func writeSRSIPSet(w io.Writer, ranges []ipAddrRange) error {
	norm := normalizeIPRanges(ranges)
	if _, err := w.Write([]byte{1}); err != nil {
		return err
	}
	var b8 [8]byte
	binary.BigEndian.PutUint64(b8[:], uint64(len(norm)))
	if _, err := w.Write(b8[:]); err != nil {
		return err
	}
	for _, r := range norm {
		fb := r.from.AsSlice()
		tb := r.to.AsSlice()
		if err := writeUvarint(w, uint64(len(fb))); err != nil {
			return err
		}
		if _, err := w.Write(fb); err != nil {
			return err
		}
		if err := writeUvarint(w, uint64(len(tb))); err != nil {
			return err
		}
		if _, err := w.Write(tb); err != nil {
			return err
		}
	}
	return nil
}

func parseSRSRuleSet(data []byte) ([]compiledRule, error) {
	if len(data) < 4 || data[0] != 'S' || data[1] != 'R' || data[2] != 'S' {
		return nil, errors.New("invalid SRS magic header")
	}
	ver := data[3]
	if ver < 1 || ver > 4 {
		return nil, fmt.Errorf("unsupported SRS format version %d", ver)
	}
	zr, err := zlib.NewReader(bytes.NewReader(data[4:]))
	if err != nil {
		return nil, fmt.Errorf("open SRS zlib stream: %w", err)
	}
	defer zr.Close()

	sr := newSRSReader(io.LimitReader(zr, srsMaxDecompressedBytes))
	ruleCount, err := sr.ReadUvarint()
	if err != nil {
		return nil, fmt.Errorf("read SRS rule count: %w", err)
	}
	if ruleCount > 100_000 {
		return nil, fmt.Errorf("SRS rule count too large: %d", ruleCount)
	}
	rules := make([]compiledRule, 0, ruleCount)
	for i := uint64(0); i < ruleCount; i++ {
		rule, err := readSRSRule(sr, 0)
		if err != nil {
			return nil, fmt.Errorf("read SRS rule #%d: %w", i, err)
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

func readSRSRule(sr *srsReader, depth int) (compiledRule, error) {
	if depth > srsMaxRuleDepth {
		return compiledRule{}, fmt.Errorf("SRS logical rule nesting depth exceeds limit (%d)", srsMaxRuleDepth)
	}
	if err := sr.chargeRule(); err != nil {
		return compiledRule{}, err
	}
	ruleType, err := sr.ReadByte()
	if err != nil {
		return compiledRule{}, err
	}
	switch ruleType {
	case srsRuleTypeDefault:
		return readSRSDefaultRule(sr)
	case srsRuleTypeLogical:
		mode, err := sr.ReadByte()
		if err != nil {
			return compiledRule{}, err
		}
		if mode != srsLogicalAnd && mode != srsLogicalOr {
			return compiledRule{}, fmt.Errorf("invalid SRS logical mode: %d", mode)
		}
		cnt, err := sr.ReadUvarint()
		if err != nil {
			return compiledRule{}, err
		}
		if cnt > 10_000 {
			return compiledRule{}, fmt.Errorf("SRS logical sub-rule count too large: %d", cnt)
		}
		subs := make([]compiledRule, 0, cnt)
		for i := uint64(0); i < cnt; i++ {
			sub, err := readSRSRule(sr, depth+1)
			if err != nil {
				return compiledRule{}, err
			}
			subs = append(subs, sub)
		}
		invert, err := sr.ReadBool()
		if err != nil {
			return compiledRule{}, err
		}
		return compiledRule{
			isLogical: isLogicalVal(true),
			logicalOr: mode == srsLogicalOr,
			subRules:  subs,
			invert:    invert,
		}, nil
	default:
		return compiledRule{}, fmt.Errorf("unknown SRS rule type: 0x%02x", ruleType)
	}
}

func isLogicalVal(v bool) bool { return v }

func readSRSDefaultRule(sr *srsReader) (compiledRule, error) {
	var r compiledRule
	for {
		itemType, err := sr.ReadByte()
		if err != nil {
			return compiledRule{}, err
		}
		if itemType == srsItemFinal {
			break
		}
		switch itemType {
		case srsItemQueryType:
			if _, err := sr.ReadUint16Slice(); err != nil {
				return compiledRule{}, err
			}
			r.hasUnsupported = true
		case srsItemNetwork:
			nets, err := sr.ReadStringSlice()
			if err != nil {
				return compiledRule{}, err
			}
			r.addNetworks(nets)
		case srsItemDomain:
			m, err := readSRSDomainMatcher(sr)
			if err != nil {
				return compiledRule{}, err
			}
			r.domainMatcher = m
			if len(m.labels) > 0 || m.isLeaf(0) {
				r.hasSupported = true
			}
		case srsItemDomainKeyword:
			kws, err := sr.ReadStringSlice()
			if err != nil {
				return compiledRule{}, err
			}
			r.addDomainKeywords(kws)
		case srsItemDomainRegex:
			res, err := sr.ReadStringSlice()
			if err != nil {
				return compiledRule{}, err
			}
			if err := r.addDomainRegexes(res); err != nil {
				return compiledRule{}, err
			}
		case srsItemSourceIPCIDR:
			if _, err := readSRSIPSet(sr); err != nil {
				return compiledRule{}, err
			}
			r.hasUnsupported = true
		case srsItemIPCIDR:
			ranges, err := readSRSIPSet(sr)
			if err != nil {
				return compiledRule{}, err
			}
			if len(ranges) > 0 {
				r.ipRanges = append(r.ipRanges, ranges...)
				r.ipRanges = normalizeIPRanges(r.ipRanges)
				r.hasSupported = true
			}
		case srsItemSourcePort:
			if _, err := sr.ReadUint16Slice(); err != nil {
				return compiledRule{}, err
			}
			r.hasUnsupported = true
		case srsItemSourcePortRange:
			if _, err := sr.ReadStringSlice(); err != nil {
				return compiledRule{}, err
			}
			r.hasUnsupported = true
		case srsItemPort:
			ports, err := sr.ReadUint16Slice()
			if err != nil {
				return compiledRule{}, err
			}
			r.addPorts(ports)
		case srsItemPortRange:
			ranges, err := sr.ReadStringSlice()
			if err != nil {
				return compiledRule{}, err
			}
			if err := r.addPortRanges(ranges); err != nil {
				return compiledRule{}, err
			}
		case srsItemProcessName, srsItemProcessPath, srsItemPackageName,
			srsItemWIFISSID, srsItemWIFIBSSID, srsItemProcessPathRegex:
			if _, err := sr.ReadStringSlice(); err != nil {
				return compiledRule{}, err
			}
			r.hasUnsupported = true
		case srsItemAdGuardDomain:
			m, err := readSRSDomainMatcher(sr)
			if err != nil {
				return compiledRule{}, err
			}
			r.adguardMatcher = m
			if len(m.labels) > 0 || m.isLeaf(0) {
				r.hasSupported = true
			}
		case srsItemNetworkType:
			if _, err := sr.ReadUint8Slice(); err != nil {
				return compiledRule{}, err
			}
			r.hasUnsupported = true
		case srsItemNetworkIsExpensive, srsItemNetworkIsConstrained:
			r.hasUnsupported = true
		default:
			return compiledRule{}, fmt.Errorf("unknown SRS rule item type: 0x%02x", itemType)
		}
	}
	invert, err := sr.ReadBool()
	if err != nil {
		return compiledRule{}, err
	}
	r.invert = invert
	return r, nil
}

func parsePortRangeString(s string) (portRange, error) {
	s = strings.TrimSpace(s)
	sep := strings.IndexByte(s, ':')
	if sep < 0 {
		sep = strings.IndexByte(s, '-')
	}
	if sep < 0 {
		p, err := parsePortNumber(s)
		if err != nil {
			return portRange{}, err
		}
		return portRange{min: p, max: p}, nil
	}
	startStr := strings.TrimSpace(s[:sep])
	endStr := strings.TrimSpace(s[sep+1:])
	minP := uint16(0)
	maxP := uint16(65535)
	if startStr != "" {
		v, err := strconv.Atoi(startStr)
		if err != nil || v < 0 || v > 65535 {
			return portRange{}, fmt.Errorf("invalid port range start %q", s)
		}
		minP = uint16(v)
	}
	if endStr != "" {
		v, err := strconv.Atoi(endStr)
		if err != nil || v < 0 || v > 65535 {
			return portRange{}, fmt.Errorf("invalid port range end %q", s)
		}
		maxP = uint16(v)
	}
	if minP > maxP {
		return portRange{}, fmt.Errorf("invalid port range %q", s)
	}
	return portRange{min: minP, max: maxP}, nil
}

// Keep unused import check satisfied when regexp is compiled in ruleset.go as well.
var _ = regexp.Compile
