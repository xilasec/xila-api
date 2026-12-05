package ownership

import (
	"context"
	"errors"

	"github.com/gofiber/fiber/v2"

	"github.com/xilasec/xila-api/internal/auth"
	"github.com/xilasec/xila-api/internal/domain"
	"github.com/xilasec/xila-api/internal/httpx"
)

// access answers who may write where (membership.Repository).
type access interface {
	AdminStatus(ctx context.Context, userID string) (isAdmin, isOwner bool, err error)
	RoleOnProject(ctx context.Context, userID, projectID string) (domain.TeamRole, bool, error)
}

// Handler serves the manual move.
type Handler struct {
	svc    *Service
	access access
}

// NewHandler constructs the handler.
func NewHandler(svc *Service, access access) *Handler { return &Handler{svc: svc, access: access} }

// Register mounts POST /assets/{id}/owner. The middleware requires editor on
// the asset's project; the handler requires it on the target too.
func (h *Handler) Register(r fiber.Router) {
	r.Post("/assets/:assetID/owner", h.move)
}

type moveRequest struct {
	ProjectID string `json:"project_id"`
}

// move files an asset (an image, with its findings and their history) in
// another project of its organization, by hand: automation never moves it
// again.
func (h *Handler) move(c *fiber.Ctx) error {
	assetID, err := httpx.ID(c, "assetID")
	if err != nil {
		return err
	}
	var body moveRequest
	if err := httpx.Parse(c, &body); err != nil {
		return err
	}
	if body.ProjectID == "" {
		return fiber.NewError(fiber.StatusBadRequest, "project_id is required")
	}
	actor := auth.CurrentActor(c)
	if actor.ProjectID != "" {
		return fiber.NewError(fiber.StatusForbidden, "a project-scoped token can't move assets between projects")
	}
	ok, err := h.canEdit(c.UserContext(), actor.UserID, body.ProjectID)
	if err != nil {
		return err
	}
	if !ok {
		return fiber.NewError(fiber.StatusNotFound, "project not found")
	}
	res, err := h.svc.MoveAsset(c.UserContext(), assetID, body.ProjectID, actor.UserID)
	switch {
	case errors.Is(err, ErrNotFound):
		return fiber.NewError(fiber.StatusNotFound, "asset or project not found")
	case errors.Is(err, ErrOtherOrg):
		return fiber.NewError(fiber.StatusBadRequest, ErrOtherOrg.Error())
	case errors.Is(err, ErrTargetHasImage):
		return fiber.NewError(fiber.StatusConflict, ErrTargetHasImage.Error())
	case err != nil:
		return err
	}
	return c.JSON(res)
}

// canEdit reports whether the user may write to the project; one they can't
// see answers like a missing one.
func (h *Handler) canEdit(ctx context.Context, userID, projectID string) (bool, error) {
	isAdmin, _, err := h.access.AdminStatus(ctx, userID)
	if err != nil || isAdmin {
		return isAdmin, err
	}
	role, ok, err := h.access.RoleOnProject(ctx, userID, projectID)
	if err != nil || !ok {
		return false, err
	}
	return role.AtLeast(domain.TeamEditor), nil
}
