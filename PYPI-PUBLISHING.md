# Enable PyPI provenance for KivoSeal

1. Sign in to PyPI and verify your email. Enable two-factor authentication.
2. If you own an existing KivoSeal project, open its Publishing settings and
   add a GitHub Actions Trusted Publisher. For a new project, use
   https://pypi.org/manage/account/publishing/ to add a pending publisher.
3. Enter these values:
   - PyPI project name: `kivoseal` (for a pending publisher)
   - Owner: `MohanDholu`
   - Repository: `kivoseal`
   - Workflow filename: `publish-pypi.yml`
   - Environment: `pypi`
4. In GitHub repository Settings > Environments, create `pypi`. You can add
   required reviewers to approve releases.
5. Commit the workflow to the repository. Push a new tag matching the version
   in `pyproject.toml`, such as `v1.11.0`. The workflow tests, builds and uploads
   the Python distribution with attestations. The `go/v...` tags are separate.
6. Check the Actions run and the release files on the PyPI project page for
   provenance. If the name is unavailable, choose a distribution name you own
   and update the PyPI settings and workflow URL accordingly.

The workflow uses GitHub's short-lived identity token. No PyPI API token is
needed. Publishing uploads a public package, so review the release and
configure the publisher before pushing the version tag.

Official guidance
- https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/
- https://docs.pypi.org/attestations/producing-attestations/
