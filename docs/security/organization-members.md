# Organization members: account discovery and consent

This page states what the member routes of an organization reveal about the accounts of the application, what the
package does about it, and what it leaves to the host. The behavior itself is described in the README, section
"Organizations".

## Assets and actors

- **Caller**: a signed-in user who manages an organization. Only administrators and organization creators (the users an
  administrator gave the organization creator role, application-wide) create organizations; the creator manages it at
  once. Anyone else manages an organization only when one of its managers, or an administrator, made it a manager.
- **Account**: any account of the application, known to the caller only by an address it guesses or already has.
- **What is protected**: whether an address has an account, and the display name of that account.

## Threats and answers

### Enumeration through the add route

A caller could add addresses one after the other and read the answers to learn which addresses have an account.

- `POST organizations/{organizationId}/members` answers 204 with no body whether or not an account uses the address.
  An address no account uses changes nothing; when e-mail confirmation is required, an account whose address is not
  confirmed is treated exactly like an address no account uses.
- Every refusal that does not depend on the account comes before the account is looked up, so it is the same for
  every address: an unknown organization or role (404 `not_found`), a caller who may not manage the organization (403
  `forbidden`), a missing or malformed address or too many roles (400 `validation_failed`).
- A role the caller may not assign is checked after the lookup, and refused (403 `forbidden`) in the same way for an
  address no account uses, an account that is not a member and a member who does not hold that role.
- The only answers that depend on the account concern one that is already a member: keeping a role it holds that the
  caller may not assign (accepted), leaving such a role out or changing the roles of an owner without being one (403
  `forbidden`), and leaving the organization without an owner (409 `last_owner`). The member listing the caller reads
  already shows these members and their roles.

### Enumeration through the member listing (limit)

The add route is not the only place where the answer shows. An account that was added appears in the member listing
(`GET organizations/{organizationId}/members`), with its address and its display name, to every member of the
organization, the caller included. A caller who adds an address and then reads the listing therefore learns whether
the address has an account and, when it has, its display name. The answer of the add route being uniform does not
change that.

Closing it needs the account's consent before it shows up anywhere: an invitation the account accepts, with pending
invitations listed by the address only. The package does not have that flow; it is a product change, not a fix of the
current routes.

The timing of the add route is not made constant either: adding an existing account writes rows, an address no account
uses does not. Since the listing answers the same question outright, the package does not pad the timing.

What the package does about it: it keeps that question to people the application trusts.

- Creating an organization needs an administrator or the organization creator role, in every authorization mode, so an
  ordinary user cannot make itself a manager.
- Adding a member by its address needs, on top of managing the organization, an administrator or an organization
  creator. Any other manager (an owner or manager someone else appointed, or the owner of an organization created before
  2.0.0) gets the same 403 `forbidden` for every address, before the address is read; it changes the roles of the members
  it already sees by their identifier (`PUT organizations/{organizationId}/members/{userId}/roles`), where a user who is
  not a member of that organization, existing or not, is the same 404.
- An owner hands out only the roles whose permissions it holds in that organization, so it cannot hand out the
  organization creator role, and that role counts only when given application-wide.

What is left: administrators and organization creators can still learn, for the organizations they manage, whether an
address has an account. They are the people the application chose to trust with it.

What a host can do on top of it:

- Give the organization creator role only to people it would let learn which addresses have an account.
- Rate limit the member routes (or every signed-in route) and watch for a caller adding many addresses.
- Keep display names free of data the account would not show to strangers, or tell users that the members of their
  organizations see their name and address.

### Silent loss of a role

A manager could take away a role it cannot give back, by mistake (a form that does not show the role) or on purpose.

- Changing roles, by identifier or by address, compares the roles held with the roles asked for: when a role taken
  away or added is one the caller may not assign, the whole change is refused (403 `forbidden`) and nothing is written.
  A role that is held and kept is not a change. Administrators may assign every role; the last owner stays protected
  for everyone.
- To send the held roles back, a manager needs their identifiers: `GET organizations/{organizationId}/roles`, open to
  the managers of that organization only, gives the identifier and name of the roles its members hold there, and the
  permissions only of the roles the caller may assign. The names are those the member listing already shows; a role
  held only in another organization or application-wide is not listed.
- Removing a member still takes all its roles away: that is what removing means, and it leaves a visible trace, the
  missing member.

### Viewing as an added account

An account added without its consent must not become an account its adder can act as. Impersonation is reserved to
administrators by default for this reason; see the impersonation threat model,
[impersonation-threat-model.md](impersonation-threat-model.md).
