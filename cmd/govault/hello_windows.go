package main

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"path/filepath"
	"syscall"
	"unsafe"

	govaultui "github.com/txchen/govault/cmd/govault/ui"
	"golang.org/x/sys/windows"
)

func platformHelloStore(server func(string) string) *helloStore {
	dir, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil || !filepath.IsAbs(dir) {
		return nil
	}
	return &helloStore{dir: filepath.Join(dir, "GoVault", "hello"), server: server, create: helloCreate, decrypt: helloDecrypt, remove: helloRemove}
}

var helloDLL = windows.NewLazySystemDLL("ncrypt.dll")
var (
	openProvider = helloDLL.NewProc("NCryptOpenStorageProvider")
	createKey    = helloDLL.NewProc("NCryptCreatePersistedKey")
	openKey      = helloDLL.NewProc("NCryptOpenKey")
	setProperty  = helloDLL.NewProc("NCryptSetProperty")
	getProperty  = helloDLL.NewProc("NCryptGetProperty")
	finalizeKey  = helloDLL.NewProc("NCryptFinalizeKey")
	encryptKey   = helloDLL.NewProc("NCryptEncrypt")
	decryptKey   = helloDLL.NewProc("NCryptDecrypt")
	deleteKey    = helloDLL.NewProc("NCryptDeleteKey")
	freeObject   = helloDLL.NewProc("NCryptFreeObject")
)

//go:uintptrescapes
func helloCall(p *windows.LazyProc, args ...uintptr) error {
	if err := p.Find(); err != nil {
		return errors.Join(govaultui.ErrHelloUnsupported, err)
	}
	status, _, _ := p.Call(args...)
	if status != 0 {
		switch uint32(status) {
		case uint32(windows.NTE_USER_CANCELLED), uint32(windows.SCARD_W_CANCELLED_BY_USER), uint32(windows.ERROR_CANCELLED):
			return govaultui.ErrBiometricCancelled
		case uint32(windows.NTE_NOT_SUPPORTED), uint32(windows.NTE_BAD_ALGID), uint32(windows.NTE_BAD_PROVIDER), uint32(windows.NTE_PROV_TYPE_NOT_DEF), uint32(windows.NTE_BAD_FLAGS), uint32(windows.NTE_INVALID_PARAMETER), uint32(windows.NTE_DEVICE_NOT_READY):
			return errors.Join(govaultui.ErrHelloUnsupported, syscall.Errno(uint32(status)))
		}
		return fmt.Errorf("%s: %w", p.Name, syscall.Errno(uint32(status)))
	}
	return nil
}
func wide(s string) *uint16 { return windows.StringToUTF16Ptr(s) }
func passport() (uintptr, error) {
	var p uintptr
	err := helloCall(openProvider, uintptr(unsafe.Pointer(&p)), uintptr(unsafe.Pointer(wide("Microsoft Passport Key Storage Provider"))), 0)
	return p, err
}
func helloSet(k uintptr, name string, data unsafe.Pointer, size uintptr) error {
	return helloCall(setProperty, k, uintptr(unsafe.Pointer(wide(name))), uintptr(data), size, 0)
}
func helloDWORD(k uintptr, name string, v uint32) error {
	return helloSet(k, name, unsafe.Pointer(&v), 4)
}
func helloPolicy(k uintptr, verify bool) error {
	for _, name := range []string{"NgcCacheType", "NgcCacheTypeProperty"} {
		var err error
		if verify {
			var v, n uint32
			err = helloCall(getProperty, k, uintptr(unsafe.Pointer(wide(name))), uintptr(unsafe.Pointer(&v)), 4, uintptr(unsafe.Pointer(&n)), 0)
			if err == nil && (n != 4 || v != 1) {
				return fmt.Errorf("mandatory Windows Hello authentication not enforced: %w", govaultui.ErrHelloUnsupported)
			}
		} else {
			err = helloDWORD(k, name, 1)
		}
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.Errno(windows.NTE_NOT_SUPPORTED)) && !errors.Is(err, syscall.Errno(windows.NTE_NOT_FOUND)) && !errors.Is(err, syscall.Errno(windows.NTE_INVALID_PARAMETER)) {
			return err
		}
	}
	return govaultui.ErrHelloUnsupported
}
func ownedHelloWindow(w windows.HWND) bool {
	var pid uint32
	_, err := windows.GetWindowThreadProcessId(w, &pid)
	return err == nil && pid == windows.GetCurrentProcessId()
}

var helloEnumCallback = windows.NewCallback(func(w windows.HWND, result *windows.HWND) uintptr {
	if windows.IsWindowVisible(w) && ownedHelloWindow(w) {
		*result = w
		return 0
	}
	return 1
})

func helloWindow() windows.HWND {
	if w := windows.GetForegroundWindow(); w != 0 && ownedHelloWindow(w) {
		return w
	}
	var w windows.HWND
	_ = windows.EnumWindows(helloEnumCallback, unsafe.Pointer(&w))
	return w
}
func helloContext(k uintptr, reason string) error {
	w := helloWindow()
	if err := helloSet(k, "HWND Handle", unsafe.Pointer(&w), unsafe.Sizeof(w)); err != nil {
		return err
	}
	msg, err := windows.UTF16FromString(reason)
	if err != nil {
		return err
	}
	return helloSet(k, "Use Context", unsafe.Pointer(&msg[0]), uintptr(len(msg)*2))
}
func helloRSA(proc *windows.LazyProc, k uintptr, label, input, out []byte) (uint32, error) {
	padding := struct {
		algorithm *uint16
		label     *byte
		length    uint32
	}{wide("SHA256"), &label[0], uint32(len(label))}
	var n uint32
	err := helloCall(proc, k, uintptr(unsafe.Pointer(&input[0])), uintptr(len(input)), uintptr(unsafe.Pointer(&padding)), uintptr(unsafe.Pointer(&out[0])), uintptr(len(out)), uintptr(unsafe.Pointer(&n)), 4)
	return n, err
}

const ncryptSilentFlag = 0x40

func helloOpen(p uintptr, name string, flags uintptr) (uintptr, error) {
	var k uintptr
	err := helloCall(openKey, p, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(wide(name))), 0, flags)
	return k, err
}
func helloDecrypt(a helloAccount, e []byte, reason string) ([]byte, error) {
	name, err := a.keyName(e)
	if err != nil {
		return nil, err
	}
	p, err := passport()
	if err != nil {
		return nil, err
	}
	defer helloCall(freeObject, p)
	k, err := helloOpen(p, name, 0)
	if err != nil {
		return nil, err
	}
	defer helloCall(freeObject, k)
	if err = helloPolicy(k, true); err != nil {
		return nil, err
	}
	if err = helloContext(k, reason); err != nil {
		return nil, err
	}
	if err = helloDWORD(k, "PinCacheIsGestureRequired", 1); err != nil {
		return nil, err
	}
	raw := make([]byte, 256)
	n, err := helloRSA(decryptKey, k, e[:helloHeaderSize], e[helloHeaderSize:], raw)
	if err != nil || n != 64 {
		clear(raw)
		if err == nil {
			err = errors.New("invalid Windows Hello user key length")
		}
		return nil, err
	}
	return raw[:64], nil
}
func helloRemove(a helloAccount, e []byte) error {
	name, err := a.keyName(e)
	if err != nil {
		return err
	}
	p, err := passport()
	if err != nil {
		return err
	}
	defer helloCall(freeObject, p)
	k, err := helloOpen(p, name, ncryptSilentFlag)
	if errors.Is(err, syscall.Errno(windows.NTE_BAD_KEYSET)) || errors.Is(err, syscall.Errno(windows.NTE_NO_KEY)) || errors.Is(err, syscall.Errno(windows.NTE_NOT_FOUND)) {
		return nil
	}
	if err != nil {
		return err
	}
	if err = helloCall(deleteKey, k, ncryptSilentFlag); err != nil {
		helloCall(freeObject, k)
	}
	return err
}
func helloCreate(a helloAccount, e, raw []byte, reason string) (err error) {
	name, err := a.keyName(e)
	if err != nil {
		return err
	}
	if len(raw) != 64 {
		return errors.New("invalid Windows Hello user key length")
	}
	p, err := passport()
	if err != nil {
		return err
	}
	defer helloCall(freeObject, p)
	var k uintptr
	if err = helloCall(createKey, p, uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(wide("RSA"))), uintptr(unsafe.Pointer(wide(name))), 0, 0); err != nil {
		return err
	}
	defer func() {
		if k != 0 {
			if err != nil {
				if del := helloCall(deleteKey, k, ncryptSilentFlag); del == nil {
					return
				} else {
					err = fmt.Errorf("Windows Hello candidate cleanup failed (%v): %w", err, del)
				}
			}
			helloCall(freeObject, k)
		} else if err != nil {
			if del := helloRemove(a, e); del != nil {
				err = fmt.Errorf("Windows Hello candidate cleanup failed (%v): %w", err, del)
			}
		}
	}()
	if err = helloDWORD(k, "Length", 2048); err != nil {
		return err
	}
	if err = helloDWORD(k, "Export Policy", 0); err != nil {
		return err
	}
	if err = helloPolicy(k, false); err != nil {
		return err
	}
	if err = helloContext(k, reason); err != nil {
		return err
	}
	if err = helloCall(finalizeKey, k, 0); err != nil {
		return err
	}
	n, err := helloRSA(encryptKey, k, e[:helloHeaderSize], raw, e[helloHeaderSize:])
	if err != nil {
		return err
	}
	if n != 256 {
		return errors.New("invalid Windows Hello ciphertext length")
	}
	if err = helloCall(freeObject, k); err != nil {
		return err
	}
	k = 0
	verified, err := helloDecrypt(a, e, reason)
	if err != nil {
		return err
	}
	defer clear(verified)
	if subtle.ConstantTimeCompare(verified, raw) != 1 {
		return errors.New("Windows Hello enrollment verification failed")
	}
	return nil
}
