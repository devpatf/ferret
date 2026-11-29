import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import s from "./config.module.css";
import { usePageTitle } from "../../app/title";
import { api, isApiError } from "../../api/client";
import { q, V1 } from "../../api/queries";
import type { Target, TargetTest } from "../../api/types";
import { useT, type TFunc } from "../../i18n";
import { Badge, Button, Card, CommandChip, Dialog, Drawer, Empty, ExplainPath, Field, FingerprintChip, Icon, Input, Kv, LabeledInput, Notice, PageHeader, Randomart, Select, SkeletonRows, Switch, TableWrap, Tags, Textarea, tableCls, toast, type Step } from "../../ui";
import { when } from "../../lib/fmt";
import { targetSetupScript } from "../../lib/targetSetup";
import { ListInput, listToTags, tagsToList } from "./common";

export default function CfgTargets() {
  const t = useT();
  usePageTitle(t("nav.cfgTargets"));
  const targets = useQuery(q.targets());
  const [filter, setFilter] = useState("");
  const [open, setOpen] = useState<Target | "new" | null>(null);
  const list = useMemo(() => {
    const f = filter.toLowerCase();
    return (targets.data ?? []).filter((x) => !f || x.name.includes(f) || x.address.includes(f) || tagsToList(x.tags).some((y) => y.includes(f)));
  }, [targets.data, filter]);
  return (
    <>
      <PageHeader
        title={t("nav.cfgTargets")}
        description={t("cfgTargets.lead")}
        actions={
          <Button variant="primary" icon="plus" onClick={() => setOpen("new")}>
            {t("cfgTargets.new")}
          </Button>
        }
      />
      <div className={s.toolbar}>
        <Input type="search" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder={t("cfgTargets.filter")} aria-label={t("cfgTargets.filter")} />
        {targets.data && <span className="subtle small">{t("targets.count", { n: list.length, total: targets.data.length })}</span>}
      </div>
      {targets.isPending ? (
        <SkeletonRows rows={6} h={44} />
      ) : targets.isError ? (
        <Notice tone="err">{targets.error.message}</Notice>
      ) : targets.data.length === 0 ? (
        <Card>
          <Empty title={t("cfgTargets.empty")} icon="layers" command="ferret apply -f targets.yaml" action={<Button variant="primary" icon="plus" onClick={() => setOpen("new")}>{t("cfgTargets.new")}</Button>}>
            {t("cfgTargets.emptyBody")}
          </Empty>
        </Card>
      ) : (
        <TableWrap label={t("nav.cfgTargets")}>
          <table>
            <thead>
              <tr>
                <th>{t("common.name")}</th>
                <th>{t("cfgTargets.address")}</th>
                <th>{t("targets.tags")}</th>
                <th>{t("cfgTargets.auth")}</th>
                <th>{t("cfgTargets.hostKey")}</th>
                <th>{t("common.status")}</th>
              </tr>
            </thead>
            <tbody>
              {list.map((x) => (
                <tr key={x.id} className={tableCls.click} tabIndex={0} onClick={() => setOpen(x)} onKeyDown={(e) => e.key === "Enter" && setOpen(x)}>
                  <td>
                    <span className={s.nameCell}>
                      <Icon name="server" className="subtle" />
                      <span>
                        <b>{x.name}</b>
                        {x.description && <small>{x.description}</small>}
                      </span>
                    </span>
                  </td>
                  <td className="mono muted">
                    {x.address}:{x.port}
                  </td>
                  <td>
                    <Tags tags={x.tags} />
                  </td>
                  <td>{authLabel(x.auth, t)}</td>
                  <td>{x.host_key_pins?.length ? <FingerprintChip fp={x.host_key_pins[0]} /> : x.host_ca ? <Badge tone="ok" icon="seal">{t("cfgTargets.hostCa")}</Badge> : <Badge tone="warn" icon="key">{t("cfgTargets.notPinned")}</Badge>}</td>
                  <td>
                    <span className="row">
                      <Badge tone={x.enabled ? "ok" : "default"}>{x.enabled ? t("common.enabled") : t("common.disabled")}</Badge>
                      {x.managed_by === "file" && <Badge icon="file">{t("common.managedByFile")}</Badge>}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      )}
      {open && <TargetDrawer key={open === "new" ? "new" : open.id} target={open === "new" ? null : open} onCreated={setOpen} onClose={() => setOpen(null)} />}
    </>
  );
}

export function authLabel(a: string, t: TFunc) {
  return a === "ferret-ca" ? t("cfgTargets.authCa") : a === "key" ? t("cfgTargets.authKey") : a === "password" ? t("cfgTargets.authPassword") : a;
}

const EMPTY: Partial<Target> = { name: "", address: "", port: 22, tags: {}, auth: "ferret-ca", description: "", enabled: true, host_ca: "" };

function TargetDrawer({ target, onCreated, onClose }: { target: Target | null; onCreated: (t: Target) => void; onClose: () => void }) {
  const t = useT();
  const qc = useQueryClient();
  const isNew = !target;
  const [edit, setEdit] = useState(isNew);
  const [form, setForm] = useState<Partial<Target>>(target ?? EMPTY);
  const [tags, setTags] = useState<string[]>(tagsToList(target?.tags));
  const [secret, setSecret] = useState("");
  const [test, setTest] = useState<TargetTest | null>(null);
  const [del, setDel] = useState(false);
  const ro = target?.managed_by === "file";
  const set = <K extends keyof Target>(k: K, v: Target[K]) => setForm((f) => ({ ...f, [k]: v }));

  const save = useMutation({
    mutationFn: () => {
      // without "secret" the server keeps the stored key or password
      const body = { ...form, tags: listToTags(tags), port: Number(form.port) || 22, secret: secret || undefined };
      return isNew ? api.post<Target>(`${V1}/targets`, body) : api.put<Target>(`${V1}/targets/${target!.id}`, body);
    },
    onSuccess: (saved) => {
      void qc.invalidateQueries({ queryKey: ["targets"] });
      void qc.invalidateQueries({ queryKey: ["my-targets"] });
      toast(isNew ? t("cfgTargets.created") : t("cfgTargets.saved"));
      // a new target opens in view mode: next steps are preparing the host, testing and pinning
      if (isNew) onCreated(saved);
      else setEdit(false);
    },
  });
  const runTest = useMutation({
    mutationFn: () => api.post<TargetTest>(`${V1}/targets/${target!.id}/test`),
    onSuccess: setTest,
  });
  const pin = useMutation({
    mutationFn: (fp: string) => api.post(`${V1}/targets/${target!.id}/pin`, { fingerprint: fp }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["targets"] });
      setTest((x) => (x ? { ...x, pinned: true, mismatch: false } : x));
      toast(t("cfgTargets.pinned"), { icon: "key" });
    },
  });
  const ca = useQuery({ ...q.ca(), enabled: !edit && target?.auth === "ferret-ca" });
  const setup = ca.data ? targetSetupScript(ca.data.target_ca) : null;
  const remove = useMutation({
    mutationFn: () => api.del(`${V1}/targets/${target!.id}`),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["targets"] });
      toast(t("cfgTargets.deleted"));
      onClose();
    },
  });

  const steps: Step[] = test
    ? [
        test.reachable ? { state: "ok", title: t("cfgTargets.tReach", { addr: `${target!.address}:${target!.port}` }) } : { state: "fail", title: t("cfgTargets.tUnreach"), detail: test.error },
        ...(test.reachable
          ? [
              test.mismatch
                ? ({ state: "fail", title: t("cfgTargets.tMismatch"), detail: test.fingerprint } as Step)
                : test.pinned
                  ? ({ state: "ok", title: t("cfgTargets.tPinned"), detail: test.fingerprint } as Step)
                  : ({ state: "warn", title: t("cfgTargets.tUnpinned"), detail: test.fingerprint } as Step),
              test.auth_ok === undefined
                ? ({ state: "skip", title: t("cfgTargets.tAuthSkip") } as Step)
                : test.auth_ok
                  ? ({ state: "ok", title: t("cfgTargets.tAuthOk", { auth: authLabel(target!.auth, t) }) } as Step)
                  : ({ state: "fail", title: t("cfgTargets.tAuthFail"), detail: test.error } as Step),
            ]
          : []),
      ]
    : [];

  return (
    <Drawer
      wide
      title={isNew ? t("cfgTargets.new") : <span className="mono">{target!.name}</span>}
      label={isNew ? t("cfgTargets.new") : target!.name}
      icon={<Icon name="server" className="muted" />}
      onClose={onClose}
      footer={
        edit ? (
          <>
            {!isNew && <Button onClick={() => setEdit(false)}>{t("common.cancel")}</Button>}
            <Button variant="primary" busy={save.isPending} onClick={() => save.mutate()} disabled={!form.name || !form.address}>
              {isNew ? t("common.create") : t("common.save")}
            </Button>
          </>
        ) : (
          <>
            {!ro && (
              <Button variant="danger" icon="trash" onClick={() => setDel(true)}>
                {t("common.delete")}
              </Button>
            )}
            <span className="grow" />
            {!ro && (
              <Button icon="edit" onClick={() => setEdit(true)}>
                {t("common.edit")}
              </Button>
            )}
          </>
        )
      }
    >
      {ro && <Notice icon="file">{t("cfgTargets.fileManaged")}</Notice>}
      {save.isError && <Notice tone="err">{isApiError(save.error) ? save.error.message : t("common.error")}</Notice>}
      {edit ? (
        <div className={s.form}>
          <div className={s.grid2}>
            <LabeledInput label={t("common.name")} mono value={form.name ?? ""} onChange={(e) => set("name", e.target.value)} required placeholder="db01" data-autofocus />
            <LabeledInput label={t("common.description")} value={form.description ?? ""} onChange={(e) => set("description", e.target.value)} placeholder={t("common.optional")} />
          </div>
          <div className={s.grid2}>
            <LabeledInput label={t("cfgTargets.address")} mono value={form.address ?? ""} onChange={(e) => set("address", e.target.value)} required placeholder="192.0.2.11" />
            <LabeledInput label={t("cfgTargets.port")} mono type="number" min={1} max={65535} value={form.port ?? 22} onChange={(e) => set("port", Number(e.target.value))} />
          </div>
          <Field label={t("targets.tags")} hint={t("cfgTargets.tagsHint")}>
            <ListInput value={tags} onChange={setTags} placeholder="env:prod role:db" label={t("targets.tags")} />
          </Field>
          <Field label={t("cfgTargets.auth")} htmlFor="tg-auth" hint={t(`cfgTargets.authHint.${form.auth}`)}>
            <Select id="tg-auth" value={form.auth} onChange={(e) => set("auth", e.target.value as Target["auth"])}>
              <option value="ferret-ca">{t("cfgTargets.authCa")}</option>
              <option value="key">{t("cfgTargets.authKey")}</option>
              <option value="password">{t("cfgTargets.authPassword")}</option>
            </Select>
          </Field>
          {form.auth === "key" && (
            <Field label={t("cfgTargets.privateKey")} hint={isNew || !target?.secret_set ? t("cfgTargets.secretHint") : t("cfgTargets.secretKeep")} htmlFor="tg-sec">
              <Textarea id="tg-sec" mono value={secret} onChange={(e) => setSecret(e.target.value)} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" autoComplete="off" spellCheck={false} />
            </Field>
          )}
          {form.auth === "password" && <LabeledInput label={t("cfgTargets.password")} type="password" value={secret} onChange={(e) => setSecret(e.target.value)} hint={isNew || !target?.secret_set ? t("cfgTargets.secretHint") : t("cfgTargets.secretKeep")} autoComplete="new-password" />}
          <Field label={t("cfgTargets.hostCaField")} hint={t("cfgTargets.hostCaHint")} htmlFor="tg-hca">
            <Input id="tg-hca" mono value={form.host_ca ?? ""} onChange={(e) => set("host_ca", e.target.value)} placeholder="ssh-ed25519 AAAA… host-ca" />
          </Field>
          <Switch checked={!!form.enabled} onChange={(v) => set("enabled", v)} label={t("cfgTargets.enabled")} description={t("cfgTargets.enabledHint")} />
        </div>
      ) : (
        <>
          <Kv
            items={[
              [t("cfgTargets.address"), <code key="a">{`${target!.address}:${target!.port}`}</code>],
              [t("targets.tags"), <Tags key="t" tags={target!.tags} />],
              [t("cfgTargets.auth"), authLabel(target!.auth, t)],
              [t("common.status"), target!.enabled ? t("common.enabled") : t("common.disabled")],
              [t("cfgTargets.updated"), `${when(target!.updated_at)} UTC`],
            ]}
          />
          {target!.auth === "ferret-ca" && (
            <div className="stack">
              <div className="label">{t("cfgTargets.setup")}</div>
              <p className="small muted" style={{ margin: 0 }}>{t("cfgTargets.setupBody")}</p>
              {ca.isPending ? <SkeletonRows rows={1} h={120} /> : setup ? <CommandChip command={setup} prompt="" multiline /> : <Notice tone="err">{ca.isError && isApiError(ca.error) ? ca.error.message : t("common.error")}</Notice>}
              <p className="small muted" style={{ margin: 0 }}>{t("cfgTargets.setupLogin")}</p>
            </div>
          )}
          <div className="stack">
            <div className="label">{t("cfgTargets.hostKey")}</div>
            {target!.host_key_pins?.length ? (
              target!.host_key_pins.map((p) => <FingerprintChip key={p} fp={p} alg={test?.host_key_type} />)
            ) : (
              <span className="muted small">{t("cfgTargets.notPinnedBody")}</span>
            )}
            {test?.randomart && <Randomart art={test.randomart} />}
            {test?.fingerprint && <p className="small muted">{t("cfgTargets.compare")} <code>ssh-keygen -lv -f /etc/ssh/ssh_host_ed25519_key.pub</code></p>}
          </div>
          <div className="stack">
            <div className="row">
              <Button icon="link" busy={runTest.isPending} onClick={() => runTest.mutate()}>
                {t("cfgTargets.test")}
              </Button>
              {test && test.reachable && !test.pinned && !ro && (
                <Button variant={test.mismatch ? "danger" : "primary"} icon="key" busy={pin.isPending} onClick={() => pin.mutate(test.fingerprint)}>
                  {test.mismatch ? t("cfgTargets.repin") : t("cfgTargets.pin")}
                </Button>
              )}
            </div>
            {runTest.isError && <Notice tone="err">{isApiError(runTest.error) ? runTest.error.message : t("common.error")}</Notice>}
            {test && <ExplainPath steps={steps} stagger={240} />}
            {test?.mismatch && <Notice tone="err" title={t("cfgTargets.mismatchTitle")}>{t("cfgTargets.mismatchBody")}</Notice>}
            {test?.banner && <pre className="small muted mono" style={{ margin: 0, whiteSpace: "pre-wrap" }}>{test.banner}</pre>}
          </div>
        </>
      )}
      {del && (
        <Dialog
          title={t("cfgTargets.deleteTitle", { name: target!.name })}
          onClose={() => setDel(false)}
          footer={
            <>
              <Button onClick={() => setDel(false)}>{t("common.cancel")}</Button>
              <Button variant="danger-solid" busy={remove.isPending} onClick={() => remove.mutate()}>
                {t("common.delete")}
              </Button>
            </>
          }
        >
          <p>{t("cfgTargets.deleteBody")}</p>
        </Dialog>
      )}
    </Drawer>
  );
}
