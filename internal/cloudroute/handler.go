package cloudroute

import (
	"errors"

	"github.com/gofiber/fiber/v2"

	"github.com/xilasec/xila-api/internal/httpx"
)

// Handler exposes a project's cloud routing (instance-admin; authz).
type Handler struct {
	repo *Repository
}

// NewHandler constructs the Handler.
func NewHandler(repo *Repository) *Handler {
	return &Handler{repo: repo}
}

// Register mounts the routes.
func (h *Handler) Register(r fiber.Router) {
	r.Get("/projects/:projectID/cloud-routing", h.Get)
	r.Put("/projects/:projectID/cloud-routing", h.Set)
	r.Post("/projects/:projectID/cloud-routing/routes", h.CreateRoute)
	r.Delete("/projects/:projectID/cloud-routing/routes/:routeID", h.DeleteRoute)
}

// Routing is a project's routing state.
type Routing struct {
	Enabled bool    `json:"enabled"`
	Routes  []Route `json:"routes"`
}

func mapErr(err error) error {
	switch {
	case errors.Is(err, ErrNoProject):
		return fiber.NewError(fiber.StatusNotFound, "project not found")
	case errors.Is(err, ErrNotFound):
		return fiber.NewError(fiber.StatusNotFound, "cloud route not found")
	case errors.Is(err, ErrDuplicate):
		return fiber.NewError(fiber.StatusConflict, err.Error())
	case errors.Is(err, ErrInvalidRoute), errors.Is(err, ErrOtherOrg), errors.Is(err, ErrSelf):
		return fiber.NewError(fiber.StatusBadRequest, err.Error())
	default:
		return err
	}
}

func (h *Handler) routing(c *fiber.Ctx, projectID string) error {
	on, err := h.repo.IsRouter(c.UserContext(), projectID)
	if err != nil {
		return mapErr(err)
	}
	routes, err := h.repo.List(c.UserContext(), projectID)
	if err != nil {
		return err
	}
	return c.JSON(Routing{Enabled: on, Routes: routes})
}

// Get handles GET /projects/{id}/cloud-routing.
func (h *Handler) Get(c *fiber.Ctx) error {
	pid, err := httpx.ID(c, "projectID")
	if err != nil {
		return err
	}
	return h.routing(c, pid)
}

// Set handles PUT /projects/{id}/cloud-routing: turns routing on or off.
func (h *Handler) Set(c *fiber.Ctx) error {
	pid, err := httpx.ID(c, "projectID")
	if err != nil {
		return err
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := c.BodyParser(&body); err != nil || body.Enabled == nil {
		return fiber.NewError(fiber.StatusBadRequest, "enabled (true or false) is required")
	}
	if err := h.repo.SetRouter(c.UserContext(), pid, *body.Enabled); err != nil {
		return mapErr(err)
	}
	return h.routing(c, pid)
}

// CreateRoute handles POST /projects/{id}/cloud-routing/routes.
func (h *Handler) CreateRoute(c *fiber.Ctx) error {
	pid, err := httpx.ID(c, "projectID")
	if err != nil {
		return err
	}
	var rt Route
	if err := c.BodyParser(&rt); err != nil {
		return fiber.NewError(fiber.StatusBadRequest, "invalid request body")
	}
	rt.RouterProjectID = pid
	created, err := h.repo.Create(c.UserContext(), rt)
	if err != nil {
		return mapErr(err)
	}
	return c.Status(fiber.StatusCreated).JSON(created)
}

// DeleteRoute handles DELETE /projects/{id}/cloud-routing/routes/{routeID}.
func (h *Handler) DeleteRoute(c *fiber.Ctx) error {
	pid, err := httpx.ID(c, "projectID")
	if err != nil {
		return err
	}
	rid, err := httpx.ID(c, "routeID")
	if err != nil {
		return err
	}
	if err := h.repo.Delete(c.UserContext(), pid, rid); err != nil {
		return mapErr(err)
	}
	return c.SendStatus(fiber.StatusNoContent)
}
