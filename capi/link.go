package capi

import (
	"slices"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/link"
	"github.com/quietly-messenger/quietly-crypto/session"
)

func (a *Args) deviceKeys() *account.DeviceKeys {
	b := a.Fixed(account.DeviceKeysSize)
	if a.bad {
		return nil
	}
	keys, err := account.NewDeviceKeys(b)
	if err != nil {
		a.bad = true
		return nil
	}
	a.keys = append(a.keys, keys)
	return keys
}

func linkOfferNew(a *Args) ([][]byte, error) {
	keys, name, host := a.deviceKeys(), a.string(), a.string()
	if err := a.done(); err != nil {
		return nil, err
	}
	if !link.ValidName(name) || !account.ValidHost(host) {
		return nil, errArgument
	}
	n, offer, code, err := link.NewOffer(keys, name, host)
	if err != nil {
		return nil, err
	}
	defer n.Wipe()
	return [][]byte{n.Export(), offer, code.Bytes(), slices.Clone(code.ID[:])}, nil
}

func linkHelloOpen(a *Args) ([][]byte, error) {
	state, hello := a.Bytes(), a.Bytes()
	if err := a.done(); err != nil {
		return nil, err
	}
	n, err := link.ImportNew(state)
	if err != nil {
		return nil, err
	}
	defer n.Wipe()
	acc, digits, reveal, err := n.Hello(hello)
	if err != nil {
		return nil, err
	}
	return [][]byte{n.Export(), []byte(digits), slices.Clone(acc.UserID[:]), slices.Clone(acc.Key), []byte(acc.Username), reveal}, nil
}

func linkGrantOpen(a *Args) ([][]byte, error) {
	state, grant := a.Bytes(), a.Bytes()
	if err := a.done(); err != nil {
		return nil, err
	}
	n, err := link.ImportNew(state)
	if err != nil {
		return nil, err
	}
	defer n.Wipe()
	content, err := n.Grant(grant)
	if err != nil {
		return nil, err
	}
	return [][]byte{content}, nil
}

func linkFinish(a *Args) ([][]byte, error) {
	kb := a.Fixed(account.DeviceKeysSize)
	state := a.Bytes()
	q := &account.IdentityQuery{}
	a.answer(q)
	if err := a.done(); err != nil {
		return nil, err
	}
	keys, err := account.NewDeviceKeys(kb)
	if err != nil {
		return nil, errArgument
	}
	defer keys.Wipe()
	n, err := link.ImportNew(state)
	if err != nil {
		return nil, err
	}
	defer n.Wipe()
	id, own, record, err := n.Finish(keys, q)
	if err != nil {
		return nil, err
	}
	out := [][]byte{packSelf(own.UserID, own.DeviceID, own.Ident, kb), slices.Clone(record), u16(own.DeviceID)}
	return append(out, identityFields(id, q.List)...), nil
}

// linkCode reads a scanned code and the server of this account.
func (a *Args) linkCode() (*link.Code, error) {
	return link.ParseCode(a.Bytes(), a.string())
}

func linkCodeRead(a *Args) ([][]byte, error) {
	code, err := a.linkCode()
	if err := a.done(); err != nil {
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	return [][]byte{slices.Clone(code.ID[:])}, nil
}

func linkOfferOpen(a *Args) ([][]byte, error) {
	code, err := a.linkCode()
	offer := a.Bytes()
	if err := a.done(); err != nil {
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	if _, err := link.ReadOffer(code, offer); err != nil {
		return nil, err
	}
	return [][]byte{[]byte(code.Name)}, nil
}

func linkHelloNew(a *Args) ([][]byte, error) {
	scanned, offer := a.Bytes(), a.Bytes()
	acc := &link.Account{UserID: a.id(), Key: slices.Clone(a.Fixed(account.PublicKeySize)), Username: a.string(), Host: a.string()}
	if err := a.done(); err != nil {
		return nil, err
	}
	if !account.ValidUsername(acc.Username) {
		return nil, errArgument
	}
	code, err := link.ParseCode(scanned, acc.Host)
	if err != nil {
		return nil, err
	}
	o, err := link.ReadOffer(code, offer)
	if err != nil {
		return nil, err
	}
	p, hello, err := o.Hello(acc)
	if err != nil {
		return nil, err
	}
	defer p.Wipe()
	return [][]byte{p.Export(), hello}, nil
}

func linkRevealOpen(a *Args) ([][]byte, error) {
	state, reveal := a.Bytes(), a.Bytes()
	if err := a.done(); err != nil {
		return nil, err
	}
	p, err := link.ImportPrimary(state)
	if err != nil {
		return nil, err
	}
	defer p.Wipe()
	digits, err := p.Reveal(reveal)
	if err != nil {
		return nil, err
	}
	return [][]byte{p.Export(), []byte(digits)}, nil
}

func linkRecord(a *Args) ([][]byte, error) {
	state, device, at := a.Bytes(), a.u16(), a.u64()
	if err := a.done(); err != nil {
		return nil, err
	}
	p, err := link.ImportPrimary(state)
	if err != nil {
		return nil, err
	}
	defer p.Wipe()
	if device == 0 {
		return nil, errArgument
	}
	rec, err := p.Record(device, at)
	if err != nil {
		return nil, err
	}
	return [][]byte{rec}, nil
}

func linkGrantNew(a *Args) ([][]byte, error) {
	state, content := a.Bytes(), a.Bytes()
	if err := a.done(); err != nil {
		return nil, err
	}
	p, err := link.ImportPrimary(state)
	if err != nil {
		return nil, err
	}
	defer p.Wipe()
	if len(content) > link.MaxContent {
		return nil, session.ErrTooLong
	}
	grant, err := p.Grant(content)
	if err != nil {
		return nil, err
	}
	return [][]byte{grant}, nil
}
