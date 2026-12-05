<script setup>
import { computed, ref, useId } from 'vue'
import UiIcon from './UiIcon.vue'
import { t } from '../i18n/index.js'

const props = defineProps({
  modelValue: { type: String, default: '' },
  label: { type: String, default: '' },
  placeholder: { type: String, default: '' },
  autocomplete: { type: String, default: 'current-password' },
  required: { type: Boolean, default: false },
  disabled: { type: Boolean, default: false },
  id: { type: String, default: '' },
  error: { type: String, default: '' },
})

const emit = defineEmits(['update:modelValue'])
const visible = ref(false)
const generatedId = useId()
const inputId = computed(() => props.id || generatedId)
</script>

<template>
  <div class="k-field">
    <label v-if="label" :for="inputId" class="k-field-label">{{ label }}</label>
    <div class="k-pw-wrap">
      <input
        :id="inputId"
        class="k-input k-pw-input"
        :class="{ 'k-input--invalid': Boolean(error) }"
        :type="visible ? 'text' : 'password'"
        :value="modelValue"
        :placeholder="placeholder"
        :autocomplete="autocomplete"
        :required="required"
        :disabled="disabled"
        :aria-invalid="Boolean(error) || undefined"
        @input="emit('update:modelValue', $event.target.value)"
      />
      <button
        type="button"
        class="k-pw-toggle k-row k-row--sm"
        :disabled="disabled"
        :aria-label="visible ? t('auth.hideSecret') : t('auth.showSecret')"
        @click="visible = !visible"
      >
        <UiIcon :name="visible ? 'eye-off' : 'eye'" :size="16" />
        <span>{{ visible ? t('common.hide') : t('common.show') }}</span>
      </button>
    </div>
    <span v-if="error" class="k-field-error" role="alert">{{ error }}</span>
  </div>
</template>

<style scoped>
.k-pw-wrap {
  position: relative;
  display: flex;
  align-items: center;
}

.k-pw-input {
  padding-right: 78px;
}

.k-pw-toggle {
  position: absolute;
  right: 5px;
  padding: 2px 7px;
  border: none;
  border-radius: var(--k-radius-xs);
  background: transparent;
  color: var(--k-text-muted);
  font-size: 11.5px;
  cursor: pointer;
}

.k-pw-toggle:hover:not(:disabled) {
  background: var(--k-hover);
  color: var(--k-text);
}
</style>
