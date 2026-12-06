## How to contribute to Citrea

Thank you for your interest in contributing to Citrea! We accept and appreciate all kinds of contributions. Before moving on, we highly advise you to read this document to be an effective contributor.

## On questions

If you have some questions regarding the project or the repository, or if there are parts in the code that you could not understand, please visit our [Discord](https://discord.com/invite/citrea). You can ask your technical questions regarding the project/repository in the #developer-chat there.

Using issues for questions creates lots of noise on the codebase, so we kindly ask you to follow this convention.

### Issues

If you see any problems regarding to code, or if you have any feature requests to be completed in the future, you may open an issue. However, before doing so, please search through the issues and pull requests to see if it's been done before to not to cause a duplicate issue.

We have two different issue templates, one for the bugs and one for the feature requests. Please open issues using these templates. If you believe that your issue does not cover all of the fields in these templates, you can skip or leave some fields short. However, in general, you should write all necessary details for others to understand or develop on top of that.

Along with that, we expect the issue owner to be active in discussions when necessary (i.e. when steps could not be reprocuded or request is not clear), so please be aware of that.

#### On typo fixes

We do not accept typo fixes as issues / pull requests as of now. If you want to contribute in that sense still, you may state it in our [Discord](https://discord.com/invite/citrea).

### Pull Requests

Let's say you decided to contribute through the code. Great! Now, firstly, before forking the repository and starting to work - please check other issues & pull requests to see whether the particular part you're interested in has been

- Discussed
- Completed
- Abandoned (closed)

After that, you may either request a task for yourself from the issues, or open an issue and state that you want to work on it. We, as maintainers, will gladly assign that particular section to you.

#### Continuous Integration

The [checks workflow](.github/workflows/checks.yml) runs lint and workspace
tests on pull requests and pushes to `nightly`. From the repository root,
run these local checks:

| Check | Command |
| --- | --- |
| Lint | `SKIP_GUEST_BUILD=1 make lint` |
| Workspace tests | `make test` |

Lint uses nightly Rust with `rustfmt` and `clippy`, while the workspace tests
use the Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml).
Install the project tools with `make install-dev-tools` as described in
the [developer setup guide](docs/dev-setup.md).

For system contract changes, install Foundry and run the same test command as
the Foundry job. Start from the repository root so Git can initialize the
contract libraries before you enter the Foundry project:

```sh
git submodule update --init --recursive
cd crates/evm/src/evm/system_contracts
forge test -vvv
```

Run the relevant checks locally before marking your pull request ready for review.

#### Styling

There's also a Git Hook for you to run, in terms of styling. You can see / run it from [here](https://github.com/chainwayxyz/citrea/blob/nightly/.githooks/pre-commit).
Alternatively, you can run `make set-git-hook` to configure it automatically via the [Makefile](https://github.com/chainwayxyz/citrea/blob/585c84a921ba0e896f449a203d199d5bac34050d/Makefile#L72).

### Code of Conduct

Our project complies with the [Code of Conduct](https://www.rust-lang.org/policies/code-of-conduct) of Rust. We expect all contributors to agree on this before contributing to the repository.

### License

All contributions under this repository will be covered by the [GPLv3](https://github.com/chainwayxyz/citrea/blob/nightly/COPYING) License.
