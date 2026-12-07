package ops

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"strconv"

	"github.com/mbevc1/paddock/internal/api"
	"github.com/mbevc1/paddock/internal/render"
	"github.com/mbevc1/paddock/internal/state"
	"github.com/mbevc1/paddock/internal/transfer"
	"github.com/mbevc1/paddock/internal/validate"
)

// importLibrary creates owner's library from a library's export unpacked below sroot, and
// removes it again if filling it fails. The owner needs the SFTP account that writes the
// library, and must not have a library already.
func importLibrary(ctx context.Context, store *state.Store, h *Host, owner state.Owner, sroot *os.Root, m transfer.Manifest, raw []byte, file string) (ImportView, error) {
	ls, err := decodeSettings[state.LibrarySettings](raw, file)
	if err != nil {
		return ImportView{}, err
	}
	if ls.Library != m.Library {
		return ImportView{}, api.Errorf(api.CodeInvalidArgument, "the export's settings name library %s, its manifest %s", ls.Library, m.Library)
	}
	if _, err := store.GetOwnerAccount(ctx, owner.ID); err != nil {
		return ImportView{}, api.Errorf(api.CodeConflict, "create %s's SFTP account first: the library's files are written as that account", owner.Name)
	}
	if has, err := store.HasOwnerLibrary(ctx, owner.ID); err != nil {
		return ImportView{}, err
	} else if has {
		return ImportView{}, api.Errorf(api.CodeConflict, "%s already has a library; remove it first, or restore one of its backups instead", owner.Name)
	}
	if err := createOwnerLibrary(ctx, store, h, importActor, owner.ID); err != nil {
		return ImportView{}, err
	}
	out, err := fillLibrary(ctx, store, h, owner, sroot, m)
	if err != nil {
		if rerr := removeOwnerLibrary(ctx, store, h, importActor, owner.ID); rerr != nil {
			h.logger().Error("removing a failed library import failed", "owner", owner.ID, "err", rerr)
			return ImportView{}, errors.Join(err, rerr)
		}
		return ImportView{}, err
	}
	if ls.Library != out.Library {
		out.Notes = append(out.Notes, "the library was at "+render.LibraryView+"/"+ls.Library+"/ on its old server and is at "+
			render.LibraryView+"/"+out.Library+"/ here: update code that names the old path")
	}
	out.Notes = append(out.Notes, "turn Library on in the PHP section of each vhost that reads it, or import those vhosts now")
	return out, nil
}

// fillLibrary streams the export's library files into owner's new library, as a restore does.
func fillLibrary(ctx context.Context, store *state.Store, h *Host, owner state.Owner, sroot *os.Root, m transfer.Manifest) (ImportView, error) {
	lib, release, err := beginLibraryTransfer(ctx, store, h, importActor, owner.ID)
	if err != nil {
		return ImportView{}, err
	}
	defer release()
	out := ImportView{Owner: owner.Name, Library: lib.folder, Databases: []string{}}
	files, err := sroot.OpenRoot(transfer.FilesDir)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return ImportView{}, err
	}
	defer files.Close()
	if fi, err := files.Lstat(m.Library); err != nil || !fi.IsDir() {
		return out, nil
	}
	limits, err := store.GetLimits(ctx, owner.ID)
	if err != nil {
		return ImportView{}, err
	}
	res, err := streamToLibrary(ctx, h, lib, "importing the library",
		func(w io.Writer) error {
			_, err := transfer.WriteTarIn(files, []string{m.Library}, []string{m.Library}, w)
			return err
		},
		"extract", "-archive", "-", "-target", lib.folder, "-replace", "-in-place", "-unwrap",
		"-max-bytes", strconv.FormatInt(int64(limits.DiskMB)<<20, 10))
	if err != nil {
		return ImportView{}, err
	}
	if err := h.run(ctx, restorecon, "-RF", BaseWWW+"/"+libraryBase+"/"+lib.folder); err != nil {
		return ImportView{}, h.applyFailed("labeling the library", err)
	}
	out.Files = res.Files
	return out, nil
}

// importLibrarySetting turns the Library setting on for an imported vhost that read its
// owner's library, once the owner here has one, and returns what the admin must still do.
func importLibrarySetting(ctx context.Context, store *state.Store, h *Host, id, readFrom string) ([]string, error) {
	n, err := validate.VhostID(id)
	if err != nil {
		return nil, err
	}
	sv, err := store.GetVhost(ctx, n)
	if err != nil {
		return nil, err
	}
	account, _, err := validate.OwnerAccount(sv.OwnerID)
	if err != nil {
		return nil, err
	}
	old := render.LibraryView + "/" + readFrom + "/"
	has, err := store.HasOwnerLibrary(ctx, sv.OwnerID)
	if err != nil {
		return nil, err
	}
	if !has {
		return []string{"on its old server the vhost read its owner's library at " + old + ": import the library with paddock import, " +
			"then turn Library on in the vhost's PHP section"}, nil
	}
	if err := setVhostLibrary(ctx, store, h, importActor, VhostLibraryArgs{VhostID: id, Enabled: true}); err != nil {
		return nil, err
	}
	if readFrom != account {
		return []string{"the vhost reads its owner's library at " + render.LibraryView + "/" + account + "/ here, not " + old +
			": update code that names the old path"}, nil
	}
	return nil, nil
}
