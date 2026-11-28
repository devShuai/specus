import { useEffect, useRef, useState, type DragEvent } from "react";
import {
  Button,
  Card,
  CardBody,
  CardHeader,
  Chip,
  Input,
  Modal,
  ModalBody,
  ModalContent,
  ModalFooter,
  ModalHeader,
  Select,
  SelectItem,
  Switch,
  Table,
  TableBody,
  TableCell,
  TableColumn,
  TableHeader,
  TableRow,
  Textarea,
  useDisclosure,
} from "@heroui/react";
import { adminApi, ApiError } from "../../api/client";
import { countOwnedResources, ownerResourcesHash } from "../../lib/ownerTransfer";
import { watchOwnershipChanges } from "../../lib/ownershipChanges";
import type {
  ClientArch,
  ClientDownloadLink,
  ClientDownloadLinkMutation,
  ClientPackageUpload,
  ClientImplementation,
  ClientPlatform,
  ManagementRole,
  ManagementUser,
  ManagementUserMutation,
  Client,
  ClientCredential,
  OwnedResourceCounts,
} from "../../api/types";
import { formatBytes, formatDateTime } from "../../lib/format";
import { notify, notifyError } from "../../components/toast";
import { MobileListCard, MobileListCardList } from "../../components/MobileListCard";
import { ConfirmModal } from "../../components/ConfirmModal";
import { EmptyState } from "../../components/EmptyState";
import { StatusChip, enabledTone } from "../../components/StatusChip";
import { archLabel, platformLabel } from "./ClientDownloadsPanel";

interface ConfirmState {
  title: string;
  description: string;
  confirmLabel?: string;
  danger?: boolean;
  action: () => Promise<void>;
}

type SystemPanelProps = {
  initializing: boolean;
  onInitializeDatabase: () => Promise<void>;
};

export function SystemPanel({ initializing, onInitializeDatabase }: SystemPanelProps) {
  const userRead = useRef(0);
  const [users, setUsers] = useState<ManagementUser[]>([]);
  const [loadingUsers, setLoadingUsers] = useState(false);
  const [savingUser, setSavingUser] = useState(false);
  const [ownedResources, setOwnedResources] = useState<{ clients: Client[]; credentials: ClientCredential[] } | null>(null);
  const [blockedDeletion, setBlockedDeletion] = useState<{ user: ManagementUser; counts: OwnedResourceCounts } | null>(null);
  const [userForm, setUserForm] = useState<ManagementUserMutation>({
    username: "",
    password: "",
    role: "USER",
    enabled: true,
  });

  const loadUsers = async () => {
    const read = ++userRead.current;
    setLoadingUsers(true);
    try {
      const [accounts, clients, credentials] = await Promise.allSettled([adminApi.listUsers(), adminApi.listClients(), adminApi.listClientCredentials()]);
      if (read !== userRead.current) return;
      if (accounts.status === "rejected") throw accounts.reason;
      setUsers(accounts.value);
      setOwnedResources(clients.status === "fulfilled" && credentials.status === "fulfilled"
        ? { clients: clients.value, credentials: credentials.value } : null);
    } catch (error) {
      if (read !== userRead.current) return;
      notifyError(error, "用户列表加载失败");
    } finally {
      if (read === userRead.current) setLoadingUsers(false);
    }
  };

  useEffect(() => {
    void loadUsers();
  }, []);
  useEffect(() => watchOwnershipChanges(() => { void loadUsers(); }), []);

  const ownedResourceLinks = (username: string) => {
    const counts = ownedResources && countOwnedResources(username, ownedResources.clients, ownedResources.credentials);
    return <span className="inline-flex flex-wrap gap-x-3 gap-y-1">
      <a className="text-primary underline" href={ownerResourcesHash(username, "clients")}
        aria-label={`查看并转移 ${username} 的客户端`}>{counts ? `${counts.clients} 个客户端` : "查看客户端"}</a>
      <a className="text-primary underline" href={ownerResourcesHash(username, "credentials")}
        aria-label={`查看并转移 ${username} 的接入凭证`}>{counts ? `${counts.credentials} 个凭证` : "查看接入凭证"}</a>
    </span>;
  };

  const createUser = async () => {
    setSavingUser(true);
    try {
      await adminApi.createUser(userForm);
      notify("用户已创建");
      setUserForm({ username: "", password: "", role: "USER", enabled: true });
      await loadUsers();
    } catch (error) {
      notifyError(error, "创建用户失败");
    } finally {
      setSavingUser(false);
    }
  };

  const [confirm, setConfirm] = useState<ConfirmState | null>(null);
  const [resetTarget, setResetTarget] = useState<ManagementUser | null>(null);

  const updateUser = async (user: ManagementUser, patch: ManagementUserMutation) => {
    try {
      await adminApi.updateUser(user.username, patch);
      notify("用户已更新");
      await loadUsers();
    } catch (error) {
      notifyError(error, "更新用户失败");
    }
  };

  const confirmToggleRole = (user: ManagementUser) => {
    const toAdmin = user.role !== "ADMIN";
    setConfirm({
      title: toAdmin ? "设为管理员" : "设为普通用户",
      description: toAdmin
        ? `确定将 ${user.username} 设为管理员吗？管理员可管理全部用户、客户端与系统配置。`
        : `确定将 ${user.username} 降为普通用户吗？其管理权限将立即失效。`,
      confirmLabel: toAdmin ? "设为管理员" : "设为普通",
      danger: toAdmin,
      action: () => updateUser(user, { role: toAdmin ? "ADMIN" : "USER" }),
    });
  };

  const confirmToggleEnabled = (user: ManagementUser) => {
    setConfirm({
      title: user.enabled ? "停用用户" : "启用用户",
      description: user.enabled
        ? `确定停用 ${user.username} 吗？停用后该用户将无法登录管理后台。`
        : `确定恢复启用 ${user.username} 吗？`,
      confirmLabel: user.enabled ? "停用" : "启用",
      danger: Boolean(user.enabled),
      action: () => updateUser(user, { enabled: !user.enabled }),
    });
  };

  const deleteUser = (user: ManagementUser) => {
    setConfirm({
      title: "删除用户",
      description: `确定删除用户 ${user.username} 吗？该操作不可恢复。`,
      confirmLabel: "删除",
      danger: true,
      action: async () => {
        try {
          await adminApi.deleteUser(user.username);
          notify("用户已删除");
          await loadUsers();
        } catch (error) {
          if (error instanceof ApiError && error.status === 409 && error.ownedResources) {
            setBlockedDeletion({ user, counts: error.ownedResources });
          } else notifyError(error, "删除用户失败");
        }
      },
    });
  };

  // ---- 客户端版本编目与可选的服务端托管发布包 ----
  const [downloadLinks, setDownloadLinks] = useState<ClientDownloadLink[]>([]);
  const [loadingDownloads, setLoadingDownloads] = useState(false);
  const [editingLink, setEditingLink] = useState<ClientDownloadLink | null>(null);
  const linkModal = useDisclosure();
  const packageModal = useDisclosure();

  const loadDownloadLinks = async () => {
    setLoadingDownloads(true);
    try {
      setDownloadLinks(await adminApi.listClientDownloads());
    } catch (error) {
      notifyError(error, "下载链接加载失败");
    } finally {
      setLoadingDownloads(false);
    }
  };

  useEffect(() => {
    void loadDownloadLinks();
  }, []);

  const openCreateLink = () => {
    setEditingLink(null);
    linkModal.onOpen();
  };

  const openEditLink = (link: ClientDownloadLink) => {
    setEditingLink(link);
    linkModal.onOpen();
  };

  const [pendingLinkIds, setPendingLinkIds] = useState<Set<number>>(new Set());

  /** 乐观更新 + 失败回滚；切换期间该行开关禁用。 */
  const toggleLinkEnabled = async (link: ClientDownloadLink) => {
    if (pendingLinkIds.has(link.id)) {
      return;
    }
    setPendingLinkIds((prev) => new Set(prev).add(link.id));
    const nextLatest = link.enabled ? false : link.isLatest;
    setDownloadLinks((prev) => prev.map((item) => (item.id === link.id
      ? { ...item, enabled: !link.enabled, isLatest: nextLatest }
      : item)));
    try {
      await adminApi.updateClientDownload(link.id, {
        implementation: link.implementation,
        platform: link.platform,
        arch: link.arch,
        displayName: link.displayName,
        downloadUrl: link.downloadUrl,
        description: link.description ?? null,
        displayOrder: link.displayOrder,
        enabled: !link.enabled,
        version: link.version,
        isLatest: nextLatest,
        changelogUrl: link.changelogUrl,
        minSupportedVersion: link.minSupportedVersion,
      });
    } catch (error) {
      setDownloadLinks((prev) => prev.map((item) => (item.id === link.id ? link : item)));
      notifyError(error, "切换状态失败");
    } finally {
      setPendingLinkIds((prev) => {
        const next = new Set(prev);
        next.delete(link.id);
        return next;
      });
    }
  };

  const markLinkLatest = async (link: ClientDownloadLink) => {
    if (link.isLatest) return;
    try {
      await adminApi.setClientDownloadLatest(link.id);
      notify(`v${link.version || "-"} 已设为最新版本`);
      await loadDownloadLinks();
    } catch (error) {
      notifyError(error, "设置最新版本失败");
    }
  };

  const deleteLink = (link: ClientDownloadLink) => {
    setConfirm({
      title: "删除下载链接",
      description: `确定删除「${link.displayName}」吗？删除后公开下载和版本检查将不再返回该条目。`,
      confirmLabel: "删除",
      danger: true,
      action: async () => {
        try {
          await adminApi.deleteClientDownload(link.id);
          notify("已删除");
          await loadDownloadLinks();
        } catch (error) {
          notifyError(error, "删除失败");
        }
      },
    });
  };

  return (
    <div className="flex flex-col gap-4">
    <div className="grid gap-4 xl:grid-cols-[minmax(0,1.5fr)_minmax(360px,0.8fr)]">
      <Card shadow="none" className="rounded-md border border-default-200 bg-content1">
        <CardHeader className="flex items-center justify-between gap-4 px-5 pb-2 pt-5">
          <div>
            <h2 className="text-lg font-semibold text-foreground">用户管理</h2>
            <p className="mt-1 text-small text-default-500">数据库用户、角色和启用状态</p>
          </div>
          <Button radius="sm" variant="flat" isLoading={loadingUsers} onPress={() => void loadUsers()}>
            刷新
          </Button>
        </CardHeader>
        <CardBody className="gap-4 px-5 pb-5 pt-2">
          <div className="grid gap-3 rounded-md border border-default-200 bg-default-50 p-3 lg:grid-cols-[1fr_1fr_150px_auto_auto]">
            <Input
              label="用户名"
              radius="sm"
              size="sm"
              value={userForm.username || ""}
              onValueChange={(username) => setUserForm((prev) => ({ ...prev, username }))}
            />
            <Input
              label="密码"
              radius="sm"
              size="sm"
              type="password"
              value={userForm.password || ""}
              onValueChange={(password) => setUserForm((prev) => ({ ...prev, password }))}
            />
            <Select
              label="角色"
              radius="sm"
              selectedKeys={[userForm.role || "USER"]}
              size="sm"
              onSelectionChange={(keys) => {
                const role = Array.from(keys)[0]?.toString() as ManagementRole | undefined;
                setUserForm((prev) => ({ ...prev, role: role || "USER" }));
              }}
            >
              <SelectItem key="USER">普通用户</SelectItem>
              <SelectItem key="ADMIN">管理员</SelectItem>
            </Select>
            <Switch
              className="self-center"
              isSelected={userForm.enabled !== false}
              size="sm"
              onValueChange={(enabled) => setUserForm((prev) => ({ ...prev, enabled }))}
            >
              启用
            </Switch>
            <Button
              className="self-center"
              color="primary"
              isLoading={savingUser}
              radius="sm"
              onPress={() => void createUser()}
            >
              创建用户
            </Button>
          </div>

          {/* mobile: 用户卡片 */}
          <div className="lg:hidden">
            <MobileListCardList
              items={users}
              isLoading={loadingUsers}
              emptyContent={<EmptyState icon="clients" title="暂无用户" />}
              renderCard={(raw) => {
                const user = raw as ManagementUser;
                return (
                  <MobileListCard
                    key={user.username}
                    title={user.username}
                    subtitle={user.builtIn ? "配置文件内置账号" : undefined}
                    badges={
                      <>
                        <StatusChip tone={user.admin ? "primary" : "default"}>{roleText(user.role)}</StatusChip>
                        <StatusChip tone={enabledTone(user.enabled)}>{user.enabled ? "启用" : "停用"}</StatusChip>
                      </>
                    }
                    fields={[
                      { label: "租户", value: user.tenantId },
                      { label: "名下资源", value: ownedResourceLinks(user.username) },
                      { label: "更新时间", value: formatDateTime(user.updatedAt) },
                    ]}
                    actions={
                      <>
                        <Button isDisabled={user.builtIn} radius="sm" size="sm" variant="flat" onPress={() => confirmToggleRole(user)}>
                          {user.role === "ADMIN" ? "设为普通" : "设为管理员"}
                        </Button>
                        <Button isDisabled={user.builtIn} radius="sm" size="sm" variant="flat" onPress={() => confirmToggleEnabled(user)}>
                          {user.enabled ? "停用" : "启用"}
                        </Button>
                        <Button isDisabled={user.builtIn} radius="sm" size="sm" variant="flat" onPress={() => setResetTarget(user)}>
                          重置密码
                        </Button>
                        <Button color="danger" isDisabled={user.builtIn} radius="sm" size="sm" variant="flat" onPress={() => deleteUser(user)}>
                          删除
                        </Button>
                      </>
                    }
                  />
                );
              }}
            />
          </div>

          {/* desktop: 表格 */}
          <div className="hidden overflow-x-auto lg:block">
            <Table
              aria-label="管理用户"
              isHeaderSticky
              removeWrapper
              classNames={{
                th: "bg-default-100",
                td: "align-middle",
              }}
            >
              <TableHeader>
                <TableColumn>用户名</TableColumn>
                <TableColumn>租户</TableColumn>
                <TableColumn>角色</TableColumn>
                <TableColumn>状态</TableColumn>
                <TableColumn>名下资源</TableColumn>
                <TableColumn>更新时间</TableColumn>
                <TableColumn className="text-right">操作</TableColumn>
              </TableHeader>
              <TableBody emptyContent={<EmptyState icon="clients" title="暂无用户" />} isLoading={loadingUsers} items={users}>
                {(user) => (
                  <TableRow key={user.username}>
                    <TableCell>
                      <div className="font-medium text-foreground">{user.username}</div>
                      {user.builtIn ? <div className="text-tiny text-default-500">配置文件内置账号</div> : null}
                    </TableCell>
                    <TableCell>{user.tenantId}</TableCell>
                    <TableCell>
                      <StatusChip tone={user.admin ? "primary" : "default"}>{roleText(user.role)}</StatusChip>
                    </TableCell>
                    <TableCell>
                      <StatusChip tone={enabledTone(user.enabled)}>{user.enabled ? "启用" : "停用"}</StatusChip>
                    </TableCell>
                    <TableCell>{ownedResourceLinks(user.username)}</TableCell>
                    <TableCell className="whitespace-nowrap text-default-500">{formatDateTime(user.updatedAt)}</TableCell>
                    <TableCell>
                      <div className="flex justify-end gap-2">
                        <Button
                          isDisabled={user.builtIn}
                          radius="sm"
                          size="sm"
                          variant="flat"
                          onPress={() => confirmToggleRole(user)}
                        >
                          {user.role === "ADMIN" ? "设为普通" : "设为管理员"}
                        </Button>
                        <Button
                          isDisabled={user.builtIn}
                          radius="sm"
                          size="sm"
                          variant="flat"
                          onPress={() => confirmToggleEnabled(user)}
                        >
                          {user.enabled ? "停用" : "启用"}
                        </Button>
                        <Button
                          isDisabled={user.builtIn}
                          radius="sm"
                          size="sm"
                          variant="flat"
                          onPress={() => setResetTarget(user)}
                        >
                          重置密码
                        </Button>
                        <Button
                          color="danger"
                          isDisabled={user.builtIn}
                          radius="sm"
                          size="sm"
                          variant="flat"
                          onPress={() => deleteUser(user)}
                        >
                          删除
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </div>
        </CardBody>
      </Card>

      <Card shadow="none" className="rounded-md border border-default-200 bg-content1">
        <CardHeader className="flex items-center justify-between gap-4 px-5 pb-2 pt-5">
          <div>
            <h2 className="text-lg font-semibold text-foreground">数据库</h2>
            <p className="mt-1 text-small text-default-500">基础数据维护</p>
          </div>
          <Button
            color="primary"
            isLoading={initializing}
            radius="sm"
            variant="flat"
            onPress={() => void onInitializeDatabase()}
          >
            初始化数据库
          </Button>
        </CardHeader>
        <CardBody className="px-5 pb-5 pt-2">
          <div className="rounded-md border border-default-200 bg-default-50 p-4 text-small text-default-600">
            初始化会补齐管理端所需的基础数据，操作前会再次确认。
          </div>
        </CardBody>
      </Card>
      <Modal isOpen={blockedDeletion !== null} onClose={() => setBlockedDeletion(null)} size="lg" placement="center">
        <ModalContent><ModalHeader>先处理名下资源，再删除账号</ModalHeader><ModalBody>
          {blockedDeletion && <>
            <p className="break-all text-small">账号「{blockedDeletion.user.username}」尚未删除。服务端当前检查到：</p>
            <div className="grid grid-cols-2 gap-3 rounded-md border border-default-200 bg-default-50 p-3">
              <p><strong className="text-xl">{blockedDeletion.counts.clients}</strong> 个客户端</p><p><strong className="text-xl">{blockedDeletion.counts.credentials}</strong> 个接入凭证</p>
            </div>
            <p className="text-small text-default-600">请分别转移或删除这些资源。零设备凭证也会阻止删除；不会自动把资源交给其他账号。</p>
            <div className="flex flex-wrap gap-2">
              <Button as="a" role="link" href={ownerResourcesHash(blockedDeletion.user.username, "clients")} variant="flat">查看并转移客户端</Button>
              <Button as="a" role="link" href={ownerResourcesHash(blockedDeletion.user.username, "credentials")} variant="flat">查看并转移接入凭证</Button>
            </div>
          </>}
        </ModalBody><ModalFooter><Button variant="flat" onPress={() => setBlockedDeletion(null)}>稍后处理</Button>
          <Button onPress={() => { const user = blockedDeletion?.user; setBlockedDeletion(null); if (user) deleteUser(user); }}>重新确认删除账号</Button>
        </ModalFooter></ModalContent>
      </Modal>
    </div>

    <Card shadow="none" className="rounded-md border border-default-200 bg-content1">
      <CardHeader className="flex flex-col items-stretch gap-4 px-5 pb-2 pt-5 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-lg font-semibold text-foreground">客户端发布</h2>
          <p className="mt-1 text-small text-default-500">
            上传受校验的发布包，按实现、平台与架构维护版本轨道。
          </p>
        </div>
        <div className="grid grid-cols-2 gap-2 sm:flex sm:flex-wrap sm:justify-end">
          <Button radius="sm" variant="flat" isLoading={loadingDownloads} onPress={() => void loadDownloadLinks()}>
            刷新
          </Button>
          <Button radius="sm" variant="bordered" onPress={openCreateLink}>
            新增外链
          </Button>
          <Button className="col-span-2 sm:col-span-1" radius="sm" color="primary" onPress={packageModal.onOpen}>
            上传发布包
          </Button>
        </div>
      </CardHeader>
      <CardBody className="gap-4 px-5 pb-5 pt-2">
        {/* mobile: 下载链接卡片 */}
        <div className="lg:hidden">
          <MobileListCardList
            items={downloadLinks}
            isLoading={loadingDownloads}
            emptyContent={<EmptyState icon="generic" title="暂无客户端版本" description="上传第一个发布包后会出现在公开下载页" />}
            renderCard={(raw) => {
              const link = raw as ClientDownloadLink;
              const pending = pendingLinkIds.has(link.id);
              return (
                <MobileListCard
                  key={link.id}
                  title={<span className="break-all">{link.displayName}</span>}
                  subtitle={link.description || undefined}
                  badges={
                    <>
                      <Chip size="sm" variant="flat" color="primary">
                        {implementationLabel(link.implementation)}
                      </Chip>
                      <Chip size="sm" variant="flat">{platformLabel(link.platform)}</Chip>
                      <Chip size="sm" variant="flat">{archLabel(link.arch)}</Chip>
                      {link.version ? <Chip size="sm" color={link.isLatest ? "success" : "default"} variant="flat">v{link.version}</Chip> : null}
                      {link.hosted ? <Chip size="sm" color="secondary" variant="flat">托管</Chip> : null}
                      <Switch
                        size="sm"
                        isSelected={link.enabled}
                        isDisabled={pending}
                        onValueChange={() => void toggleLinkEnabled(link)}
                      >
                        启用
                      </Switch>
                    </>
                  }
                  fields={[
                    {
                      label: "URL",
                      value: (
                        <a
                          className="break-all font-mono text-tiny text-primary hover:underline"
                          href={link.downloadUrl}
                          rel="noopener noreferrer"
                          target="_blank"
                        >
                          {link.downloadUrl}
                        </a>
                      ),
                    },
                    { label: "排序", value: link.displayOrder },
                    { label: "文件", value: link.fileSize ? formatBytes(link.fileSize) : "外部链接" },
                    { label: "SHA-256", value: link.sha256 ? <span className="break-all font-mono text-tiny">{link.sha256}</span> : "-" },
                  ]}
                  actions={
                    <>
                      <Button size="sm" radius="sm" variant="flat" onPress={() => openEditLink(link)}>
                        编辑
                      </Button>
                      {!link.isLatest && link.version ? (
                        <Button size="sm" radius="sm" color="success" variant="flat" onPress={() => void markLinkLatest(link)}>
                          设为最新
                        </Button>
                      ) : null}
                      <Button
                        size="sm"
                        radius="sm"
                        color="danger"
                        variant="flat"
                        onPress={() => deleteLink(link)}
                      >
                        删除
                      </Button>
                    </>
                  }
                />
              );
            }}
          />
        </div>

        {/* desktop: 表格 */}
        <div className="hidden overflow-x-auto lg:block">
          <Table
            aria-label="客户端发布版本"
            isHeaderSticky
            removeWrapper
            classNames={{ th: "bg-default-100", td: "align-middle" }}
          >
            <TableHeader>
              <TableColumn>实现</TableColumn>
              <TableColumn>平台 / 架构</TableColumn>
              <TableColumn>名称</TableColumn>
              <TableColumn>版本</TableColumn>
              <TableColumn>URL</TableColumn>
              <TableColumn>校验</TableColumn>
              <TableColumn>启用</TableColumn>
              <TableColumn className="text-right">操作</TableColumn>
            </TableHeader>
            <TableBody emptyContent={<EmptyState icon="generic" title="暂无客户端版本" description="上传第一个发布包后会出现在公开下载页" />} isLoading={loadingDownloads} items={downloadLinks}>
              {(link) => {
                const pending = pendingLinkIds.has(link.id);
                return (
                <TableRow key={link.id}>
                  <TableCell>
                    <Chip size="sm" variant="flat" color="primary">
                      {implementationLabel(link.implementation)}
                    </Chip>
                  </TableCell>
                  <TableCell>
                    <div className="flex flex-wrap gap-1">
                      <Chip size="sm" variant="flat">{platformLabel(link.platform)}</Chip>
                      <Chip size="sm" variant="flat">{archLabel(link.arch)}</Chip>
                    </div>
                  </TableCell>
                  <TableCell>
                    <div className="font-medium">{link.displayName}</div>
                    {link.description ? (
                      <div className="text-tiny text-default-500">{link.description}</div>
                    ) : null}
                  </TableCell>
                  <TableCell>
                    <div className="flex flex-wrap gap-1">
                      <Chip size="sm" color={link.isLatest ? "success" : "default"} variant="flat">
                        {link.version ? `v${link.version}` : "未标版本"}
                      </Chip>
                      {link.hosted ? <Chip size="sm" color="secondary" variant="flat">托管</Chip> : null}
                    </div>
                  </TableCell>
                  <TableCell>
                    <a
                      className="block max-w-64 truncate font-mono text-tiny text-primary hover:underline"
                      href={link.downloadUrl}
                      rel="noopener noreferrer"
                      target="_blank"
                      title={link.downloadUrl}
                    >
                      {link.downloadUrl}
                    </a>
                  </TableCell>
                  <TableCell>
                    <div className="text-tiny text-default-500">{link.fileSize ? formatBytes(link.fileSize) : "外部文件"}</div>
                    {link.sha256 ? <div className="max-w-32 truncate font-mono text-tiny" title={link.sha256}>{link.sha256}</div> : null}
                  </TableCell>
                  <TableCell>
                    <Switch
                      aria-label="启用"
                      size="sm"
                      isSelected={link.enabled}
                      isDisabled={pending}
                      onValueChange={() => void toggleLinkEnabled(link)}
                    />
                  </TableCell>
                  <TableCell>
                    <div className="flex justify-end gap-2">
                      <Button size="sm" radius="sm" variant="flat" onPress={() => openEditLink(link)}>
                        编辑
                      </Button>
                      {!link.isLatest && link.version ? (
                        <Button size="sm" radius="sm" color="success" variant="flat" onPress={() => void markLinkLatest(link)}>
                          设为最新
                        </Button>
                      ) : null}
                      <Button
                        size="sm"
                        radius="sm"
                        color="danger"
                        variant="flat"
                        onPress={() => deleteLink(link)}
                      >
                        删除
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
                );
              }}
            </TableBody>
          </Table>
        </div>
      </CardBody>
    </Card>

    <EditClientDownloadModal
      disclosure={linkModal}
      link={editingLink}
      onSaved={() => void loadDownloadLinks()}
    />
    <UploadClientPackageModal
      disclosure={packageModal}
      onSaved={() => void loadDownloadLinks()}
    />
    <ResetPasswordModal
      user={resetTarget}
      onClose={() => setResetTarget(null)}
      onSubmit={async (password) => {
        if (resetTarget) {
          await updateUser(resetTarget, { password });
        }
      }}
    />
    <ConfirmModal
      isOpen={confirm != null}
      onClose={() => setConfirm(null)}
      onConfirm={() => confirm?.action()}
      title={confirm?.title ?? ""}
      description={confirm?.description}
      confirmLabel={confirm?.confirmLabel}
      danger={confirm?.danger}
    />
    </div>
  );
}

interface ResetPasswordModalProps {
  user: ManagementUser | null;
  onClose: () => void;
  onSubmit: (password: string) => Promise<void>;
}

/** 重置密码弹窗：替代原生 prompt，密码不明文展示且需二次确认。 */
function ResetPasswordModal({ user, onClose, onSubmit }: ResetPasswordModalProps) {
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (user) {
      setPassword("");
      setConfirmPassword("");
    }
  }, [user]);

  const passwordError = !password
    ? "请输入新密码"
    : password.length < 6
      ? "密码至少 6 位"
      : "";
  const confirmError = confirmPassword && confirmPassword !== password ? "两次输入的密码不一致" : "";
  const invalid = Boolean(passwordError) || Boolean(confirmError);

  const submit = async () => {
    if (invalid || saving) {
      return;
    }
    setSaving(true);
    try {
      await onSubmit(password);
      onClose();
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal isOpen={user != null} onClose={onClose} size="sm" placement="center">
      <ModalContent>
        <ModalHeader className="text-base">重置密码「{user?.username}」</ModalHeader>
        <ModalBody className="gap-3">
          <Input
            autoComplete="new-password"
            label="新密码"
            type="password"
            value={password}
            onValueChange={setPassword}
            isInvalid={Boolean(password && passwordError)}
            errorMessage={password ? passwordError : ""}
          />
          <Input
            autoComplete="new-password"
            label="确认新密码"
            type="password"
            value={confirmPassword}
            onValueChange={setConfirmPassword}
            isInvalid={Boolean(confirmError)}
            errorMessage={confirmError}
          />
        </ModalBody>
        <ModalFooter>
          <Button variant="flat" onPress={onClose} isDisabled={saving}>
            取消
          </Button>
          <Button color="primary" isDisabled={invalid} isLoading={saving} onPress={() => void submit()}>
            重置密码
          </Button>
        </ModalFooter>
      </ModalContent>
    </Modal>
  );
}

function implementationLabel(impl: string): string {
  switch (impl) {
    case "java":
      return "Java";
    case "go":
      return "Go";
    case "csharp":
      return ".NET";
    case "android":
      return "Android";
    default:
      return impl;
  }
}

interface UploadClientPackageModalProps {
  disclosure: ReturnType<typeof useDisclosure>;
  onSaved: () => void;
}

function UploadClientPackageModal({ disclosure, onSaved }: UploadClientPackageModalProps) {
  const [file, setFile] = useState<File | null>(null);
  const [implementation, setImplementation] = useState<ClientImplementation>("go");
  const [platform, setPlatform] = useState<ClientPlatform>("linux");
  const [arch, setArch] = useState<ClientArch>("x64");
  const [version, setVersion] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [description, setDescription] = useState("");
  const [changelogUrl, setChangelogUrl] = useState("");
  const [minSupportedVersion, setMinSupportedVersion] = useState("");
  const [isLatest, setIsLatest] = useState(false);
  const [enabled, setEnabled] = useState(true);
  const [dragging, setDragging] = useState(false);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!disclosure.isOpen) return;
    setFile(null);
    setVersion("");
    setDisplayName("");
    setDescription("");
    setChangelogUrl("");
    setMinSupportedVersion("");
    setIsLatest(false);
    setEnabled(true);
  }, [disclosure.isOpen]);

  const chooseImplementation = (value: ClientImplementation) => {
    setImplementation(value);
    if (value === "android") {
      setPlatform("android");
      setArch("any");
    } else if (platform === "android") {
      setPlatform("any");
    }
  };

  const selectPackageFile = (nextFile: File) => {
    setDisplayName((current) => !current.trim() || current === file?.name ? nextFile.name : current);
    setFile(nextFile);
  };

  const acceptDroppedFile = (event: DragEvent<HTMLLabelElement>) => {
    event.preventDefault();
    setDragging(false);
    const dropped = event.dataTransfer.files.item(0);
    if (dropped) selectPackageFile(dropped);
  };

  const upload = async () => {
    if (!file || !version.trim() || !displayName.trim()) {
      notify("请选择文件并填写版本号与显示名称", "error");
      return;
    }
    const body: ClientPackageUpload = {
      file,
      implementation,
      platform,
      arch,
      version: version.trim().replace(/^v/, ""),
      displayName: displayName.trim(),
      description: description.trim() || null,
      changelogUrl: changelogUrl.trim() || null,
      minSupportedVersion: minSupportedVersion.trim().replace(/^v/, "") || null,
      enabled,
      isLatest,
    };
    setSaving(true);
    try {
      await adminApi.uploadClientPackage(body);
      notify(`v${body.version} 发布包已上传`);
      disclosure.onClose();
      onSaved();
    } catch (error) {
      notifyError(error, "发布包上传失败");
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal isOpen={disclosure.isOpen} onOpenChange={disclosure.onOpenChange} size="2xl" scrollBehavior="inside">
      <ModalContent className="bg-content1">
        {(onClose) => (
          <>
            <ModalHeader className="flex flex-col items-start gap-1">
              <span>上传客户端发布包</span>
              <span className="text-tiny font-normal text-default-500">服务端计算大小与 SHA-256；设为最新后客户端才会收到升级提示。</span>
            </ModalHeader>
            <ModalBody className="gap-4">
              <label
                htmlFor="client-package-file"
                className={`flex min-h-32 cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed px-5 py-6 text-center transition ${dragging ? "border-primary bg-primary-50 dark:bg-primary-500/10" : "border-default-300 bg-default-50 hover:border-primary"}`}
                onDragEnter={(event) => { event.preventDefault(); setDragging(true); }}
                onDragOver={(event) => event.preventDefault()}
                onDragLeave={() => setDragging(false)}
                onDrop={acceptDroppedFile}
              >
                <input
                  id="client-package-file"
                  className="sr-only"
                  type="file"
                  onChange={(event) => {
                    const selected = event.target.files?.item(0);
                    if (selected) selectPackageFile(selected);
                  }}
                />
                <span className="font-medium text-foreground">{file ? file.name : "拖入发布包，或点击选择文件"}</span>
                <span className="mt-1 text-tiny text-default-500">{file ? formatBytes(file.size) : "APK、JAR、ZIP、tar.gz 均按二进制原样托管"}</span>
              </label>

              <div className="grid gap-3 sm:grid-cols-3">
                <Select label="实现" selectedKeys={[implementation]} onSelectionChange={(keys) => {
                  const value = Array.from(keys)[0]?.toString() as ClientImplementation | undefined;
                  if (value) chooseImplementation(value);
                }}>
                  <SelectItem key="go">Go</SelectItem>
                  <SelectItem key="csharp">.NET</SelectItem>
                  <SelectItem key="java">Java</SelectItem>
                  <SelectItem key="android">Android</SelectItem>
                </Select>
                <Select isDisabled={implementation === "android"} label="操作系统" selectedKeys={[platform]} onSelectionChange={(keys) => {
                  const value = Array.from(keys)[0]?.toString() as ClientPlatform | undefined;
                  if (value) setPlatform(value);
                }}>
                  <SelectItem key="any">跨平台</SelectItem>
                  <SelectItem key="windows">Windows</SelectItem>
                  <SelectItem key="linux">Linux</SelectItem>
                  <SelectItem key="macos">macOS</SelectItem>
                  <SelectItem key="android" isDisabled={implementation !== "android"}>Android</SelectItem>
                </Select>
                <Select isDisabled={implementation === "android"} label="架构" selectedKeys={[arch]} onSelectionChange={(keys) => {
                  const value = Array.from(keys)[0]?.toString() as ClientArch | undefined;
                  if (value) setArch(value);
                }}>
                  <SelectItem key="any">跨架构</SelectItem>
                  <SelectItem key="x64">x86_64</SelectItem>
                  <SelectItem key="arm64">ARM64</SelectItem>
                </Select>
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <Input isRequired label="版本号" maxLength={32} placeholder="1.4.0" value={version} onValueChange={setVersion} />
                <Input isRequired label="显示名称" placeholder="Android 客户端 1.4.0" value={displayName} onValueChange={setDisplayName} />
                <Input label="最低支持版本（可选）" maxLength={32} placeholder="1.2.0" value={minSupportedVersion} onValueChange={setMinSupportedVersion} />
                <Input label="更新说明 URL（可选）" placeholder="https://…" value={changelogUrl} onValueChange={setChangelogUrl} />
              </div>
              <Textarea label="版本说明（可选）" maxRows={3} value={description} onValueChange={setDescription} />
              <div className="flex flex-wrap gap-5 rounded-md border border-default-200 bg-default-50 p-3">
                <Switch isDisabled={!enabled} isSelected={isLatest} onValueChange={setIsLatest}>设为此目标的最新版本</Switch>
                <Switch isSelected={enabled} onValueChange={(value) => {
                  setEnabled(value);
                  if (!value) setIsLatest(false);
                }}>公开下载</Switch>
              </div>
            </ModalBody>
            <ModalFooter>
              <Button variant="flat" onPress={onClose} isDisabled={saving}>取消</Button>
              <Button color="primary" isLoading={saving} onPress={() => void upload()}>校验并上传</Button>
            </ModalFooter>
          </>
        )}
      </ModalContent>
    </Modal>
  );
}

interface EditClientDownloadModalProps {
  disclosure: ReturnType<typeof useDisclosure>;
  link: ClientDownloadLink | null;
  onSaved: () => void;
}

function EditClientDownloadModal({ disclosure, link, onSaved }: EditClientDownloadModalProps) {
  const [implementation, setImplementation] = useState<ClientImplementation>("java");
  const [platform, setPlatform] = useState<ClientPlatform>("any");
  const [arch, setArch] = useState<ClientArch>("any");
  const [displayName, setDisplayName] = useState("");
  const [downloadUrl, setDownloadUrl] = useState("");
  const [sha256, setSha256] = useState("");
  const [fileSize, setFileSize] = useState("");
  const [description, setDescription] = useState("");
  const [displayOrder, setDisplayOrder] = useState("0");
  const [enabled, setEnabled] = useState(true);
  const [version, setVersion] = useState("");
  const [isLatest, setIsLatest] = useState(false);
  const [changelogUrl, setChangelogUrl] = useState("");
  const [minSupportedVersion, setMinSupportedVersion] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!disclosure.isOpen) {
      return;
    }
    if (link) {
      setImplementation(link.implementation);
      setPlatform(link.platform);
      setArch(link.arch);
      setDisplayName(link.displayName);
      setDownloadUrl(link.downloadUrl);
      setSha256(link.sha256 ?? "");
      setFileSize(link.fileSize ? String(link.fileSize) : "");
      setDescription(link.description ?? "");
      setDisplayOrder(String(link.displayOrder));
      setEnabled(link.enabled);
      setVersion(link.version ?? "");
      setIsLatest(link.isLatest === true);
      setChangelogUrl(link.changelogUrl ?? "");
      setMinSupportedVersion(link.minSupportedVersion ?? "");
    } else {
      setImplementation("java");
      setPlatform("any");
      setArch("any");
      setDisplayName("");
      setDownloadUrl("");
      setSha256("");
      setFileSize("");
      setDescription("");
      setDisplayOrder("0");
      setEnabled(true);
      setVersion("");
      setIsLatest(false);
      setChangelogUrl("");
      setMinSupportedVersion("");
    }
  }, [disclosure.isOpen, link]);

  const chooseImplementation = (value: ClientImplementation) => {
    setImplementation(value);
    if (value === "android") {
      setPlatform("android");
      setArch("any");
    } else if (platform === "android") {
      setPlatform("any");
    }
  };

  const save = async () => {
    if (!displayName.trim() || !downloadUrl.trim() || !version.trim()) {
      notify("请填写版本号、名称和下载 URL", "error");
      return;
    }
    const normalizedSha256 = sha256.trim().toLowerCase();
    const normalizedFileSize = fileSize.trim() ? Number(fileSize) : null;
    if (!link?.hosted && normalizedSha256 && !/^[0-9a-f]{64}$/.test(normalizedSha256)) {
      notify("SHA-256 必须是 64 位十六进制字符", "error");
      return;
    }
    if (!link?.hosted && normalizedFileSize !== null
      && (!Number.isSafeInteger(normalizedFileSize) || normalizedFileSize <= 0)) {
      notify("文件字节数必须是正整数", "error");
      return;
    }
    if (!link?.hosted && isLatest && (!normalizedSha256 || normalizedFileSize === null)) {
      notify("发布外部最新版本前，请填写 Release 资产的 SHA-256 和文件字节数", "error");
      return;
    }
    setSaving(true);
    const body: ClientDownloadLinkMutation = {
      implementation,
      platform,
      arch,
      displayName: displayName.trim(),
      downloadUrl: downloadUrl.trim(),
      description: description.trim() || null,
      displayOrder: Number(displayOrder) || 0,
      enabled,
      version: version.trim().replace(/^v/, ""),
      ...(!link?.hosted ? {
        sha256: normalizedSha256 || null,
        fileSize: normalizedFileSize,
      } : {}),
      isLatest,
      changelogUrl: changelogUrl.trim() || null,
      minSupportedVersion: minSupportedVersion.trim().replace(/^v/, "") || null,
    };
    try {
      if (link) {
        await adminApi.updateClientDownload(link.id, body);
        notify("已更新");
      } else {
        await adminApi.createClientDownload(body);
        notify("已创建");
      }
      disclosure.onClose();
      onSaved();
    } catch (error) {
      notifyError(error, "保存失败");
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal isOpen={disclosure.isOpen} onOpenChange={disclosure.onOpenChange} size="lg">
      <ModalContent>
        {(onClose) => (
          <>
            <ModalHeader>{link ? `编辑下载链接 #${link.id}` : "新增下载链接"}</ModalHeader>
            <ModalBody className="gap-3">
              <div className="grid gap-3 sm:grid-cols-3">
                <Select
                  label="实现"
                  selectedKeys={[implementation]}
                  onSelectionChange={(keys) => {
                    const value = Array.from(keys)[0]?.toString() as ClientImplementation | undefined;
                    if (value) chooseImplementation(value);
                  }}
                >
                  <SelectItem key="java">Java</SelectItem>
                  <SelectItem key="go">Go</SelectItem>
                  <SelectItem key="csharp">.NET</SelectItem>
                  <SelectItem key="android">Android</SelectItem>
                </Select>
                <Select
                  isDisabled={implementation === "android"}
                  label="操作系统"
                  selectedKeys={[platform]}
                  onSelectionChange={(keys) => {
                    const value = Array.from(keys)[0]?.toString() as ClientPlatform | undefined;
                    if (value) setPlatform(value);
                  }}
                >
                  <SelectItem key="any">跨平台</SelectItem>
                  <SelectItem key="windows">Windows</SelectItem>
                  <SelectItem key="linux">Linux</SelectItem>
                  <SelectItem key="macos">macOS</SelectItem>
                  <SelectItem key="android" isDisabled={implementation !== "android"}>Android</SelectItem>
                </Select>
                <Select
                  isDisabled={implementation === "android"}
                  label="架构"
                  selectedKeys={[arch]}
                  onSelectionChange={(keys) => {
                    const value = Array.from(keys)[0]?.toString() as ClientArch | undefined;
                    if (value) setArch(value);
                  }}
                >
                  <SelectItem key="any">跨架构</SelectItem>
                  <SelectItem key="x64">x86_64</SelectItem>
                  <SelectItem key="arm64">ARM64</SelectItem>
                </Select>
              </div>
              <Input
                label="版本号"
                value={version}
                onValueChange={setVersion}
                maxLength={32}
                isRequired
                placeholder="1.4.0"
              />
              <Input
                label="名称"
                value={displayName}
                onValueChange={setDisplayName}
                maxLength={120}
                isRequired
                placeholder="例如：Java 客户端 1.2.0"
              />
              <Input
                isDisabled={link?.hosted === true}
                label="下载 URL"
                value={downloadUrl}
                onValueChange={setDownloadUrl}
                maxLength={1024}
                isRequired
                placeholder="https://..."
              />
              <div className="grid gap-3 sm:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
                <Input
                  isDisabled={link?.hosted === true}
                  label="SHA-256"
                  value={sha256}
                  onValueChange={setSha256}
                  maxLength={64}
                  placeholder="Release 资产的 64 位摘要"
                />
                <Input
                  isDisabled={link?.hosted === true}
                  label="文件字节数"
                  type="number"
                  min={1}
                  value={fileSize}
                  onValueChange={setFileSize}
                  placeholder="例如 18432000"
                />
              </div>
              <p className="text-tiny text-default-500">
                {link?.hosted
                  ? "托管包的地址、摘要和大小由服务端计算，不能手动修改。"
                  : "GitHub Release 外链标记为最新版本时，摘要和字节数必填；客户端会在安装前校验。"}
              </p>
              <Textarea
                label="说明（可选）"
                value={description}
                onValueChange={setDescription}
                maxRows={3}
                placeholder="哈希值、签名说明等"
              />
              <div className="grid gap-3 sm:grid-cols-2">
                <Input label="最低支持版本（可选）" maxLength={32} value={minSupportedVersion} onValueChange={setMinSupportedVersion} />
                <Input label="更新说明 URL（可选）" value={changelogUrl} onValueChange={setChangelogUrl} />
              </div>
              <div className="grid gap-3 sm:grid-cols-[120px_1fr] sm:items-center">
                <Input
                  label="排序"
                  type="number"
                  value={displayOrder}
                  onValueChange={setDisplayOrder}
                />
                <div className="flex flex-wrap gap-4">
                  <Switch isSelected={enabled} onValueChange={(value) => {
                    setEnabled(value);
                    if (!value) setIsLatest(false);
                  }}>启用</Switch>
                  <Switch isDisabled={!enabled} isSelected={isLatest} onValueChange={setIsLatest}>最新版本</Switch>
                </div>
              </div>
            </ModalBody>
            <ModalFooter>
              <Button variant="flat" onPress={onClose}>
                取消
              </Button>
              <Button color="primary" isLoading={saving} onPress={() => void save()}>
                保存
              </Button>
            </ModalFooter>
          </>
        )}
      </ModalContent>
    </Modal>
  );
}

function roleText(role: ManagementRole) {
  return role === "ADMIN" ? "管理员" : "普通用户";
}
